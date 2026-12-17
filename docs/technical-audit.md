# Technical audit — OneCLI

|                       |                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------- |
| Source repository     | https://github.com/divyanshu-iitian/onecli (fork of https://github.com/onecli/onecli) |
| Audited commit        | `3912c74` (`main`, v1.42.0, 318-commit history)                                       |
| Derivative repository | https://github.com/dscyrus07-dev/onecli                                               |
| License               | Apache-2.0 (`LICENSE` present; modification notices added per §4)                     |
| Audit date            | 2026                                                                                  |

## 1. Summary

OneCLI is a credential-injection gateway for AI agents: agents hold placeholder
keys, and a Rust forward proxy (CONNECT + plaintext HTTP + MITM for HTTPS)
resolves the caller's identity from `Proxy-Authorization` agent tokens, evaluates
per-project policy, decrypts stored secrets, and injects real credentials into
the outbound request — headers, URL path segments, or query parameters. A
Next.js dashboard (`apps/web`) manages agents, secrets, policy rules, vault
connections and approvals; `packages/api` holds the shared route/service layer
and `packages/db` the Prisma schema.

The repository is a pnpm + Turbo monorepo at version 1.42.0. The gateway is
~22.8k lines of Rust with an edition system (`edition_oss` default;
`edition_onprem_*` / `edition_cloud` swap in `ee/` modules via cfg-flags).
The TypeScript side is ~500 source files across `apps/web`, `packages/api`,
`packages/db` and `packages/ui`.

The codebase is well-hardened for its job: secrets are stored AES-256-GCM,
injection rules are matched on the _effective_ forward host (post-CONNECT-rewrite),
CA key material is generated per-install via `rcgen`, and per-agent deny-by-default
policy is evaluated inside the MITM path, not just at CONNECT time. The audit
still found four real defects — one of them a policy-bypass — all fixed in this
derivative.

## 2. Audit method

1. Read the gateway core end-to-end: `main.rs`, `gateway.rs`, `connect.rs`,
   `gateway/forward.rs`, `gateway/mitm.rs`, `inject.rs`, `secret_inject.rs`,
   `policy.rs`, `policy_engine/`, `auth.rs`, `crypto.rs`, `ca.rs`, `vault/`,
   `apps.rs`, `approval.rs`, `telemetry*.rs`, `summary/`.
2. Verified README claims against implementation (ports 10254/10255,
   `Proxy-Authorization: Basic base64(token:)`, deny-by-default, vault fallback).
3. Built and ran the gateway test suite on `stable-x86_64-pc-windows-gnu`
   (MSVC BuildTools on this machine lack linker binaries; GNU toolchain via
   WinLibs MinGW was used instead):
   `cargo test` → **514 unit + 8 integration tests pass**;
   `cargo clippy -- -D warnings` → **clean**; `cargo fmt --check` → **clean**.
4. Installed workspace deps (`pnpm install`, pnpm 9.0.0 via Corepack) and ran
   `pnpm check-types` (tsc for `web`/`api`/`db`/`ui` + clippy) → **all green**;
   `pnpm --filter @onecli/api test` → **568 vitest tests pass**.
5. Scanned the full 318-commit history for private keys, tokens and common
   cloud credential shapes — **clean** (only test fixtures and the documented
   AWS example key ID `AKIAIOSFODNN7EXAMPLE`).

## 3. Findings

### 3.1 Fixed in this derivative

| #   | Severity | File                         | Issue                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --- | -------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **High** | `apps/gateway/src/policy.rs` | **`is_llm_host` domain-boundary bypass.** Known-LLM hosts are carved out of deny-by-default policy (`enforce_deny = has_injections && !is_llm_host(host)` in `gateway/forward.rs` and `gateway/websocket.rs`). The check used substring matching (`host.contains("openai.com")` …), so `openai.com.attacker.tld` or `evilopenai.com` was treated as trusted LLM traffic and skipped default-deny enforcement. **Fix:** `LLM_HOST_SUFFIXES` table + label-boundary match — the host must equal a provider domain or be a subdomain of it. |
| 2   | Medium   | `apps/gateway/src/auth.rs`   | **Expired session JWTs authenticated forever.** `validate_oauth` decoded the NextAuth `authjs.session-token` HS256 JWT with `validate_exp = false`, so a stolen or stale session cookie never expired at the proxy. **Fix:** `session_validation()` keeps `exp` optional (NextAuth may omit it) but no longer disables expiry validation — a token carrying a past `exp` is rejected.                                                                                                                                                    |
| 3   | Medium   | `apps/gateway/src/inject.rs` | **Duplicate query params leaked the placeholder.** `apply_set_param` replaced only the _first_ occurrence of an injected name. For `?api_key=FAKE&api_key=FAKE` the second copy survived; servers that read the last occurrence received the placeholder credential instead of the real secret. **Fix:** every occurrence is replaced (and the pair appended when absent).                                                                                                                                                               |
| 4   | Low      | `apps/gateway/src/inject.rs` | **Case-sensitive `Basic` scheme.** `extract_agent_token` required `Proxy-Authorization: Basic ` verbatim; RFC 7235/7617 scheme names are case-insensitive, so `basic …` from conforming clients was ignored (401/407). **Fix:** scheme parsed positionally and compared case-insensitively.                                                                                                                                                                                                                                              |

### 3.2 Verified design choices (not bugs)

- **Listener binds `0.0.0.0` by default.** This is a proxy; unauthenticated
  requests are rejected at auth (401/407) and the token is required for any
  forwarding or MITM. Bind address is configurable.
- **`is_llm_host` carve-out is intentional.** Known LLM endpoints bypass
  deny-by-default so agents can always reach model providers; traffic is still
  logged. The bug was the _matching_, not the policy.
- **Secrets re-resolved per request.** Vault and policy rules are re-read inside
  the MITM path per request, so revocations and rule edits take effect without
  reconnecting. CONNECT-time vault creds are a fallback, not the primary path.
- **Session-JWT audience/issuer checks.** NextAuth does not emit `aud`/`iss` on
  session tokens; validating only signature + `exp` matches upstream behavior.
- **Synthetic interceptions.** `default_interceptions` (e.g. Codex
  onecli-managed token refresh returning a synthetic 200) is deliberate — the
  gateway answers some provider calls locally by design.

### 3.3 Residual risks / follow-ups (not addressed)

- The plaintext HTTP forward path shares the injection pipeline; deployments
  that terminate TLS upstream should confirm `enforce_deny` semantics for
  non-CONNECT traffic.
- `exp`-less session JWTs are still accepted when the claim is absent
  (upstream-compatible); consider requiring `exp` if the deployment mints
  its own tokens.
- MITM requires agents to trust the generated CA; `docker-compose` mounts it,
  but manual installs must distribute `ca.pem`.

## 4. Validation evidence

| Check                                 | Result                                   |
| ------------------------------------- | ---------------------------------------- |
| `cargo test` (gateway, GNU toolchain) | 514 unit + 8 integration passed          |
| `cargo clippy -- -D warnings`         | clean                                    |
| `cargo fmt --check`                   | clean                                    |
| `pnpm check-types` (tsc ×4 + clippy)  | 5/5 tasks green                          |
| `pnpm --filter @onecli/api test`      | 568 passed                               |
| `pnpm install` (lockfile integrity)   | clean, 921 packages, lockfile up to date |
| History secret scan (318 commits)     | no live secrets found                    |

## 5. Derivative changes

New tests added: `llm_host_matches_apex_and_subdomains`,
`llm_host_rejects_lookalike_domains` (policy.rs),
`extract_token_case_insensitive_scheme`,
`inject_set_param_replaces_all_duplicate_params` (inject.rs),
`session_jwt_{valid,expired,without_exp,wrong_secret}_*` (auth.rs) —
7 tests total, all green.

Docs added under `docs/`: `technical-audit.md` (this file), `system-design.md`,
`MRD.md`, `PRD.md`, `diagrams/architecture.mmd`, `diagrams/injection-flow.mmd`.
`CHANGELOG.md` gained a derivative entry; README gained attribution and updated
clone URL. Original upstream copyright and `CHANGELOG` history are untouched.
