# System design — OneCLI

This document describes how OneCLI is put together as of `main` (`3912c74`,
v1.42.0). It complements the README feature tour with the internal request
paths, trust boundaries, and the edition system.

## 1. Components

```
apps/
  web/        Next.js 16 dashboard + API surface (port 10254)
  gateway/    Rust credential-injection proxy (port 10255)
packages/
  api/        Shared route/service layer consumed by the web app
  db/         Prisma schema, migrations, generated client
  ui/         shadcn/ui component package
docker/       Dockerfile (gateway + web image) and compose stack
```

- **Gateway (`onecli-gateway`)** — single Tokio binary. Hyper `h1` server
  handling plaintext HTTP proxying and `CONNECT` tunnels, plus axum for the
  health/admin surface. Editions are selected at compile time via cfg-flags
  (`edition_oss` default; `edition_onprem_slim`, `edition_onprem_full`,
  `edition_cloud` swap in `ee/` module variants).
- **Web app** — Next.js App Router. Auth.js (NextAuth) session cookies; the
  same HS256 session JWT the browser uses is accepted by the gateway for
  OAuth-mode agent tokens. Single-user "local mode" needs no OAuth config.
- **Postgres** — agents, secrets (ciphertext), injection rules, policy rules
  (`policy_rules_v2`), vault connections, approvals, request log.
- **`packages/api`** — Hono-style routes + services shared between the web
  app's API surface and any embedding app; where most business logic lives.

## 2. Trust boundaries and data flow

### 2.1 CONNECT path (HTTPS interception)

1. Agent opens `CONNECT host:443` with
   `Proxy-Authorization: Basic base64(<agent-token>:)`.
2. `connect.rs` resolves the token → agent → project/org context
   (`ProxyContext`: organization id, project id, resolved app availability set).
3. The gateway decides whether to MITM: an interception is only useful if some
   rule can inject or observe. Otherwise it tunnels raw bytes.
4. For intercepted tunnels the gateway generates a per-host leaf certificate
   signed by the install-local CA (`ca.rs`, `rcgen`; leafs cached in `cache.rs`)
   and terminates TLS with `rustls`. The agent must trust that CA.
5. Inside the tunnel each request goes through `gateway/forward.rs`.

### 2.2 Request path (inside MITM, and plaintext HTTP)

Per request, in order:

1. **Default interceptions** — `default_interceptions.rs` may answer the call
   locally (e.g. a synthetic token-refresh response for managed tools).
2. **App-availability pre-check** — `apps::app_availability_block` rejects
   requests to providers the project hasn't enabled (set resolved at CONNECT).
3. **Policy evaluation** — `policy_engine::evaluate` (first-match engine over
   `policy_rules_v2`) or the legacy strictest-wins `policy::is_blocked` /
   `check_rate_limit` path. Deny-by-default applies when the project carries
   injection rules — _unless_ the effective host is a known LLM provider
   (`is_llm_host`, the carve audited in `technical-audit.md` §3.1.1).
4. **Injection** — `inject.rs::apply_injections` applies each matching
   `InjectionRule`: `Authorization`/generic headers, `set_param` query
   replacement, or URL-path templating (`secret_inject.rs` builds the concrete
   header/param values per provider type — Anthropic, OpenAI, OAuth, AWS
   SigV4 in `gateway/finalizers/`).
5. **Forwarding** — upstream request over `hyper-util` client; WebSocket
   upgrades go through `gateway/websocket.rs` with the same policy check.
6. **Observability** — `telemetry.rs`/`telemetry_core.rs` and `summary/`
   record bounded, redacted request metadata (per-provider summarizers for
   Gmail/Calendar etc.) for the dashboard's activity feed. `approval.rs`
   implements wait/wake for human approval rules.

### 2.3 Secret custody

- Stored secrets are AES-256-GCM ciphertext (`crypto.rs`); the key comes from
  `SECRET_ENCRYPTION_KEY` or an auto-generated install key.
- **Vault fallback**: if a referenced secret lives in Bitwarden
  (`vault/bitwarden.rs`, `bitwarden_db.rs`) or 1Password (`vault/onepassword.rs`),
  the gateway resolves it at request time; CONNECT-time resolution is the
  fallback path when the store is unreachable mid-request.
- Real credentials are never returned to the agent — they are written directly
  into the upstream request inside the proxy.

## 3. Edition system

`main.rs` and friends gate module variants with `#[cfg(edition_*)]`. OSS
(default) uses in-repo `auth.rs`, `cache.rs`, `approval.rs`, `ee_apps.rs`,
`org_routes.rs`; on-prem/cloud editions substitute `ee/` implementations of
auth (Cognito), cache, approvals and org routing. `edition.rs` exposes the
capability flags the rest of the code checks.

## 4. Configuration surface

- `DATABASE_URL` — Postgres (Prisma for web, `sqlx` `PgPool` for the gateway).
- `NEXTAUTH_SECRET` — enables Google-OAuth multi-user mode; also the HS256 key
  the gateway uses to validate session JWTs.
- `SECRET_ENCRYPTION_KEY` — AES-256-GCM key for stored secrets.
- `POLICY_ENFORCE_V2` — gates the first-match policy engine (with legacy
  fallback on load error).
- `GOOGLE_CLIENT_ID/SECRET` — OAuth provider.

## 5. Failure modes

| Failure                          | Behavior                                         |
| -------------------------------- | ------------------------------------------------ |
| Vault unreachable mid-request    | CONNECT-time fallback credentials used           |
| `policy_rules_v2` load error     | legacy strictest-wins path remains authoritative |
| Missing/invalid agent token      | 401 (CONNECT) / 407 (HTTP proxy)                 |
| Unknown agent or app not enabled | request refused before any upstream call         |
| Rule matches but secret missing  | request proceeds without that injection; logged  |

## 6. Diagrams

- `diagrams/architecture.mmd` — component/data-flow view.
- `diagrams/injection-flow.mmd` — sequence of a CONNECT request through
  auth, policy, injection and forwarding.
