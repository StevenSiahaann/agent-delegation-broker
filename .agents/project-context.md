# Project-Specific Engineering Context (`project-context.md`)

---

## 1. Project Identity & Architecture
- **Service / Project Name**: `agent-delegation-broker` (Enterprise SSO & Agent Delegation Broker)
- **Architecture Pattern**: `Modular Monolith` (Default — Rule 10)
- **Bounded Contexts / Domain Modules** (`internal/modules/`):
  - `identitybridge`: OIDC (PKCE + RFC 9207) & SAML 2.0 (XMLDSig + XXE/XSW pre-guard) federation, broker user sessions, Back-Channel Logout & SAML SLO
  - `agentregistry`: AI Agent identities (`private_key_jwt`), Resource Server registrations, scope ceilings, and audience allowlists
  - `delegation`: RFC 8693 Token Exchange, RFC 8707 Resource Indicators, Scope Attenuation Engine, RFC 9449 DPoP binding, HITL Approval Gate, Per-Tenant Ed25519 JWKS Key Ring
  - `revocation`: 3-Layer Fail-Closed Revocation (300s TTL + Redis JTI/Epoch + PG fallback), Authenticated RFC 7662 Introspection, OpenID SSF/CAEP 1.0 SET & HMAC Webhook Inbox, Transactional Outbox (CloudEvents 1.0) + DLQ
  - `audit`: Append-only `audit_logs` forensic trail and CQRS denormalized read projections

## 2. Project Tech Stack (Go 1.27 Gold Standard — Verified November 2026)
- **Backend Language & Runtime**: `Go 1.27` (`CGO_ENABLED=0` static binary, `gcr.io/distroless/static-debian12:nonroot` < 25MB)
- **HTTP Router & OpenAPI 3.1**: `net/http` (Go 1.22+ enhanced routing) + OpenAPI 3.1 contract endpoint (`/api/openapi.json`, `/api/docs`)
- **Cryptography & Protocols**: Go stdlib (`crypto/ed25519`, `crypto/aes`, `crypto/cipher`, `crypto/subtle`, `net/netip`), `github.com/lestrrat-go/jwx/v3` (Ed25519 JWT/JWKS/SET/DPoP), `github.com/google/uuid` (RFC 9562 `uuid.NewV7()`), pure-Go XMLDSig + Strict XML Pre-Guard
- **Database**: `PostgreSQL 18` (native `uuidv7()`, `FORCE ROW LEVEL SECURITY`) + `github.com/jackc/pgx/v5` (`pgxpool`)
- **Cache & Revocation Store**: `Redis 7` (`github.com/redis/go-redis/v9`)
- **Observability**: Go stdlib `log/slog` (Single-line NDJSON + recursive PII/secret scrubber) + `context.Context` W3C `traceparent` + OpenTelemetry -> `Jaeger`
- **Testing**: `go test -race -cover ./...` (AAA Unit Tests), `testcontainers-go` (PostgreSQL 18 FORCE RLS + Redis 7 Integration Tests)

## 3. Local Build, Test, & Verification Commands
- **Tidy Dependencies**: `go mod tidy`
- **Run Static Analysis**: `go vet ./...`
- **Run Unit Tests (Race + Coverage)**: `go test -race -cover ./internal/...`
- **Build Static Binary**: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/broker ./cmd/broker`
- **Run Mandatory 5-Gate Harness**: `./.agents/hooks/scripts/harness-verify.sh`

## 4. Domain-Specific Invariants & Overrides
- **Hard Token TTL Ceiling**: Agent delegation JWTs MUST NEVER exceed `300` seconds (5 minutes) and MUST be `>= 10` seconds.
- **Monotonic Attenuation & Non-Extending Sub-Delegation**: Every exchange strictly attenuates scopes (`User ∩ AgentMax ∩ TenantPolicy ∩ Grant ∩ Requested`). Hop 2 sub-delegation depth is capped at `2` and MUST enforce `exp_child <= min(exp_parent, now + 300s)`.
- **Fail-Closed Revocation**: Introspection and token exchange MUST NEVER fail-open when Redis is unavailable; fall back to PostgreSQL with a `500ms` timeout, or return `503`.
- **Zero Static Private Keys in Git**: Never commit PEM private keys even in test fixtures; always generate ephemeral Ed25519 keys at runtime via `crypto/ed25519.GenerateKey`.
- **Multi-Tenant Defense-in-Depth**: Every tenant-scoped table enforces `FORCE ROW LEVEL SECURITY` using `broker_app (NOBYPASSRLS)` and `set_config('app.current_tenant_id', $1, true)` inside every transaction.
- **Structured Logging**: Raw `fmt.Print*` / `log.Print*` / `println` are forbidden in production packages (`cmd/`, `internal/`); always use `internal/shared/telemetry`.
