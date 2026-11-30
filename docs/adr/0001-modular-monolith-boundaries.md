# ADR-0001: Modular Monolith with Strict Bounded Contexts

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Principal Security & Identity Engineer
- **Governance:** Rule 03 (Clean Use-Case Architecture) & Rule 10 (Modular Monolith by Default)

## Context
An Enterprise SSO & Agent Delegation Broker spans five distinct security responsibilities: inbound IdP federation (OIDC/SAML), agent/resource-server registration, RFC 8693 token exchange, real-time revocation, and compliance auditing. Splitting these into five network microservices prematurely would introduce distributed transactions across revocation commits, double network latency on token exchange ($p95$ budget $< 45\text{ms}$), and create operational overhead without asymmetric scaling evidence.

## Decision
Build `agent-delegation-broker` as a **Modular Monolith** deployed as a single cohesive Go 1.27 static binary (`CGO_ENABLED=0`, `< 25MB` Distroless container) containing 5 strictly encapsulated domain modules under `internal/modules/`:
1. `identitybridge`
2. `agentregistry`
3. `delegation`
4. `revocation`
5. `audit`

### Architectural Invariants
- **Zero Cross-Module SQL JOINs**: Modules never query tables owned by another module directly; inter-module reads/commands pass through explicit Application Ports (Go interfaces) or Domain Events.
- **Single ACID Commit for Revocation**: Revoking a session/grant atomically updates state, appends `audit_logs`, and writes `outbox_events` in one PostgreSQL transaction.
- **Extraction Readiness**: If `POST /t/:tenant/oauth/introspect` grows $100\times$ above minting volume, `internal/modules/revocation` can be extracted into a dedicated edge verification service reading the same Redis cluster + read replica with minimal refactoring.

## Consequences
- **Positive**: Sub-45ms token exchange, ACID revocation consistency, simple local/CI testability via single Docker Compose stack.
- **Trade-off**: Engineers must respect module boundary discipline (enforced via code review and port interfaces).

