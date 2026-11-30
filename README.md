# Enterprise SSO & Agent Delegation Broker (Go 1.27)

> **OIDC / SAML 2.0 Identity Bridge issuing 5-minute, strictly scoped asymmetric JWTs (`at+jwt`, Ed25519) to AI agents acting on a user's behalf (`RFC 8693`), with 3-layer Fail-Closed automatic revocation (`OIDC Back-Channel Logout`, `SAML SLO`, `OpenID SSF/CAEP 1.0`, and Tenant Kill-Switch).**

Governed by the **Universal Enterprise AI Engineering Standard** ([AGENTS.md](./AGENTS.md) & [project-context.md](./.agents/project-context.md)).

## Architecture Highlights

- **Go 1.27 Modular Monolith** (`CGO_ENABLED=0` static binary $\rightarrow$ `<25MB` Distroless non-root image) with 5 isolated bounded contexts (`identitybridge`, `agentregistry`, `delegation`, `revocation`, `audit`).
- **Hard 300-Second Token Ceiling** + **Mathematical Scope Attenuation** (`User ∩ AgentMax ∩ TenantPolicy ∩ Grant ∩ Requested`).
- **Non-Extending Sub-Delegation (`act` chain, max depth 2)**: `exp_child <= min(exp_parent, now + 300s)`.
- **Human-in-the-Loop (HITL) Step-Up Gate** for `HIGH_RISK` scopes (`OWASP LLM06:2025` / `ASI02` / `ASI03:2026`).
- **Sender-Constrained Tokens via DPoP (`RFC 9449`)** (`cnf.jkt` RFC 7638 thumbprint) & **MCP Discovery (`RFC 9728`)**.
- **PostgreSQL 18 Native `uuidv7()` + `FORCE ROW LEVEL SECURITY`** with separated DB roles (`broker_migrator`, `broker_app NOBYPASSRLS`, `broker_worker`) and append-only `audit_logs`.
- **Fail-Closed Revocation**: Redis $O(1)$ JTI/Epoch pipeline with automatic PostgreSQL fallback ($< 500\text{ms}$), never fail-open.

## Quickstart

```bash
# 1. Tidy & verify Go dependencies (Go 1.27)
go mod tidy

# 2. Run unit tests with race detector & coverage
go test -race -cover ./internal/...

# 3. Run mandatory 5-gate verification harness
./.agents/hooks/scripts/harness-verify.sh

# 4. Spin up local PostgreSQL 18 + Redis 7 + Jaeger
docker compose up -d
```

## Architecture Decision Records & Learning Notes

- [ADR-0001: Modular Monolith Boundaries](./docs/adr/0001-modular-monolith-boundaries.md)
- [ADR-0002: Hybrid 5-Min JWT & Fail-Closed Revocation](./docs/adr/0002-hybrid-5min-jwt-fail-closed-revocation.md)
- [ADR-0003: Per-Tenant Ed25519 JWKS, DPoP & SAML XSW Defense](./docs/adr/0003-per-tenant-ed25519-dpop-and-saml-xsw-defense.md)
- [Learning Notes — Phase 1: Cryptography, FORCE RLS & Scope Attenuation](./docs/learning-notes/phase-01-cryptography-rls-and-scope-attenuation.md)
