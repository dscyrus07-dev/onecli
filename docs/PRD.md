# Product requirements — OneCLI

## 1. Product statement

OneCLI is "the secret vault for AI agents": store credentials once, give agents
placeholder keys, and let the gateway inject the real secret into outbound
HTTP(S) calls. The agent never sees the key.

## 2. User stories

- As a **developer**, I run `docker compose up` and get a dashboard
  (localhost:10254) + gateway (localhost:10255) with no `.env` required.
- As a **developer**, I create an agent, copy its access token into my agent's
  `HTTPS_PROXY` config, and its API calls "just work" with `FAKE_KEY`.
- As an **operator**, I scope each agent to specific apps/providers and set
  deny-by-default so it cannot reach arbitrary hosts.
- As a **security lead**, I read per-agent, per-path request logs with secrets
  redacted, and I require human approval for destructive provider calls.
- As a **team**, I keep long-lived credentials in Bitwarden/1Password and let
  the gateway fetch them at request time.

## 3. Feature requirements

### 3.1 Gateway

| Requirement           | Detail                                                                                                  | Status          |
| --------------------- | ------------------------------------------------------------------------------------------------------- | --------------- |
| HTTP forward proxy    | Plaintext `http://` requests proxied with same pipeline                                                 | shipped         |
| CONNECT + MITM        | Per-host leaf certs from install CA (`ca.rs`); leaf cache                                               | shipped         |
| Agent tokens          | `Proxy-Authorization: Basic base64(token:)` — scheme case-insensitive _(this derivative)_               | shipped + fixed |
| Header injection      | `Authorization: Bearer`, `x-api-key`, generic headers w/ formats                                        | shipped         |
| Path injection        | Credential embedded in URL path template                                                                | shipped         |
| Query injection       | `set_param` — replaces **all** duplicate params _(this derivative)_                                     | shipped + fixed |
| Provider templates    | Anthropic, OpenAI (API key + OAuth), GitHub, AWS SigV4 finalizer                                        | shipped         |
| Policy: legacy        | strictest-wins allow/block + per-agent rate limits                                                      | shipped         |
| Policy: v2            | first-match engine over `policy_rules_v2`, flag-gated with legacy fallback                              | shipped         |
| Deny-by-default       | Active once a project has injections; LLM hosts carved out via label-boundary match _(this derivative)_ | shipped + fixed |
| Approvals             | rule-level wait/wake with timeout                                                                       | shipped         |
| Default interceptions | synthetic responses for managed-tool endpoints                                                          | shipped         |
| WebSocket             | same policy check on upgraded connections                                                               | shipped         |
| Telemetry             | bounded, redacted summaries per provider                                                                | shipped         |

### 3.2 Dashboard / API

| Requirement                 | Detail                                                                           | Status          |
| --------------------------- | -------------------------------------------------------------------------------- | --------------- |
| Agents CRUD + token minting | per-agent access tokens                                                          | shipped         |
| Secrets CRUD                | AES-256-GCM at rest                                                              | shipped         |
| Policy rule authoring       | priority, host/path/method conditions, v2 first-match                            | shipped         |
| App catalog                 | provider registry governing availability per project                             | shipped         |
| Vault connections           | Bitwarden, 1Password                                                             | shipped         |
| Activity feed               | per-request log w/ provider-aware summaries                                      | shipped         |
| Auth modes                  | single-user local mode; Google OAuth via NextAuth                                | shipped         |
| Session security            | gateway validates HS256 session JWT incl. `exp` when present _(this derivative)_ | shipped + fixed |

## 4. Release-quality gates (this derivative)

- `cargo test`: 514 unit + 8 integration tests.
- `cargo clippy -D warnings`, `cargo fmt --check`: clean.
- `pnpm check-types`: all 5 packages green.
- `@onecli/api` vitest: 568 tests green.
- 7 new regression tests covering the four fixes (see
  `docs/technical-audit.md` §3.1 / §5).

## 5. Non-goals for this derivative

- No changes to the upstream feature set or APIs beyond the four audited
  fixes.
- No EE/cloud edition enablement — `edition_oss` only was built and tested.
- No packaging changes (Docker image, install script untouched).
