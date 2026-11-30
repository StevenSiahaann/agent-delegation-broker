# ADR-0002: Hybrid 5-Minute JWT & 3-Layer Fail-Closed Revocation

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Principal Security & Identity Engineer
- **Governance:** Rule 01 (OWASP), Rule 13 (Caching), Rule 16 (Webhooks/Events)

## Context
Purely stateless JWTs cannot be revoked before `exp`; purely opaque database tokens create heavy primary-DB load on every API call. For autonomous AI agents acting on a user's behalf, a 1-hour stateless token is unacceptable during employee offboarding, SSO logout, or prompt-injection runaway loops—even a 5-minute window allows hundreds of tool calls.

## Decision
Adopt a **3-Layer Hybrid Fail-Closed Architecture**:
1. **Layer 1 — Hard Cryptographic Ceiling**: Every delegation JWT has `10s <= (exp - iat) <= 300s` (5 minutes max). Hop 2 sub-delegations enforce `exp_child <= min(exp_parent, now + 300s)`.
2. **Layer 2 — Sub-Second Redis Epoch & JTI Store (Fail-Closed)**:
   - Single Redis pipeline checks `rev:jti:<jti>`, `rev:dgt:<dgt>`, `rev:sid:<sid>`, `rev:user:<tenant>:<subHash>`, and `rev:tenant_epoch:<tenant>` ($O(1)$, $p95 < 15\text{ms}$).
   - **Authenticated RFC 7662 Introspection**: Resource Servers authenticate via `private_key_jwt` and may ONLY introspect tokens whose `aud` matches their registered `audience_uri`.
   - **Fail-Closed Guarantee**: If Redis is unavailable or times out, the broker NEVER returns `active: true`. It falls back to an indexed PostgreSQL revocation lookup (`statement_timeout = 500ms`); if PostgreSQL also fails, it returns HTTP `503`.
3. **Layer 3 — Automatic Triggered Revocation**:
   - Inbound OIDC Back-Channel Logout (`logout_token`), SAML SLO (`LogoutRequest`), OpenID SSF 1.0 / CAEP 1.0 Security Event Tokens (`application/secevent+jwt`, RFC 8417), and HMAC-SHA256 SCIM webhooks (`timingSafeEqual` + `inbox_events`) trigger cascading revocation within $< 500\text{ms}$.

## Consequences
- **Positive**: Immediate kill-switch semantics ($< 500\text{ms}$) while keeping Resource Server local cryptographic verification fast and preventing token-oracle attacks.
- **Trade-off**: High-security MCP tools perform an authenticated introspection/epoch call (mitigated by $p95 < 15\text{ms}$ Redis pipeline).

