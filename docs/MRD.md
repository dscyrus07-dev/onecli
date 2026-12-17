# Market requirements — OneCLI

## 1. Problem

AI agents increasingly act on behalf of users: they call SaaS APIs, cloud
services, and model providers. Today those credentials are usually baked into
agent configs, environment variables, or prompts:

- **Credential sprawl** — the same API key copied into N agents, each a leak
  surface.
- **No revocation granularity** — rotating a key means touching every agent;
  killing one agent's access means finding everywhere its key lives.
- **No audit trail** — providers log "the key", not "which agent, for which
  user, on which path".
- **Prompt leakage** — agents that can read their own credentials can be
  induced to exfiltrate them.

## 2. Target users

| Segment                                | Need                                                                                                  |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| Solo developers running local agents   | One place to put keys; agents get `FAKE_KEY` placeholders; zero-infra local mode                      |
| Teams deploying agents in shared infra | Per-agent tokens, per-project policy, approval workflows, audit log                                   |
| Security-conscious orgs                | Deny-by-default egress, encrypted-at-rest secrets, vault integration instead of a second secret store |

## 3. Market context

- **Secrets managers** (Vault, AWS SM, Doppler, 1Password/Bitwarden) store
  secrets but still hand the plaintext to whatever asks — the agent still sees
  the key.
- **Egress proxies / SWGs** inspect traffic but don't understand per-agent
  identity or inject provider-specific auth shapes.
- **AI-gateway products** (LLM proxies) cover model endpoints only; OneCLI's
  scope is arbitrary HTTPS APIs an agent calls (GitHub, Gmail, AWS, …) plus
  LLM hosts.

The differentiator is **injection at the proxy layer**: the agent is
structurally unable to see real credentials, and policy attaches to agent
identity rather than network location.

## 4. Requirements

### 4.1 Functional

- FR-1 Agents authenticate to the gateway with per-agent access tokens
  (`Proxy-Authorization`), not with real credentials.
- FR-2 Credentials inject as headers, URL path segments, or query params, per
  provider templates.
- FR-3 HTTPS interception (CONNECT + MITM) with an install-local CA; plaintext
  HTTP forward proxy for non-TLS upstreams.
- FR-4 Per-project policy: allow/block rules, rate limits, and deny-by-default
  once injections are configured; known LLM providers exempt from the deny
  carve (see FR-4a).
- FR-4a LLM-provider detection must match on domain-label boundaries so
  lookalike hosts cannot escape enforcement. _(fixed in this derivative)_
- FR-5 Session tokens must honor `exp` when present. _(fixed in this
  derivative)_
- FR-6 Injection must rewrite _all_ occurrences of a credential parameter so
  the placeholder cannot survive to the upstream. _(fixed in this derivative)_
- FR-7 Human approval gates for sensitive rules (wait/wake semantics).
- FR-8 Vault integration (Bitwarden, 1Password) as an alternate secret source.
- FR-9 Bounded, redacted activity logging per request for the dashboard.

### 4.2 Non-functional

- NFR-1 Secrets encrypted at rest (AES-256-GCM); decrypted only in-request.
- NFR-2 Sub-millisecond policy evaluation on the hot path; DB reads cached
  with TTL (`cache.rs`).
- NFR-3 Single binary + docker compose for local; no mandatory cloud dep.
- NFR-4 RFC-compliant HTTP behavior (e.g. case-insensitive auth schemes —
  fixed in this derivative).

## 5. Success metrics (for a derivative maintainer)

- Gateway test suite stays green on `cargo test`; clippy `-D warnings` clean.
- `pnpm check-types` and `@onecli/api` vitest suite green.
- No real secrets present in git history (verified: clean at `3912c74`).

## 6. Out of scope

- Being a general service mesh (no mTLS identity, no L4 routing).
- Replacing org SSO; OAuth mode is delegation to Google, not an IdP.
- Host-based EDR/DLP — the gateway sees only traffic explicitly proxied.
