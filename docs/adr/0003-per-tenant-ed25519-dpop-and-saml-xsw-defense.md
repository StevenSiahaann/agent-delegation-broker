# ADR-0003: Per-Tenant Ed25519 JWKS, Optional DPoP & Structural SAML XSW Defense

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Principal Security & Identity Engineer
- **Governance:** Rule 01 (Cryptographic Failures), Rule 18 (Multi-Tenancy)

## Context
1. Sharing symmetric HMAC secrets (`HS256`) with downstream Resource Servers creates a catastrophic forgery risk (any compromised tool server can mint arbitrary admin JWTs). Sharing a single global asymmetric key across all enterprise tenants widens cryptographic blast radius during rotation or incident response.
2. Bearer tokens stolen from an agent runtime can still be replayed within their 5-minute window unless sender-constrained.
3. SAML 2.0 XML parsers have a long history of XXE and XML Signature Wrapping (XSW 1–8) vulnerabilities (including recent ecosystem advisories such as `CVE-2025-47949`).

## Decision
1. **Per-Tenant Ed25519 (`EdDSA`) Key Rings**:
   - Each tenant owns an isolated signing key ring (`signing_keys` protected by PostgreSQL `FORCE ROW LEVEL SECURITY` and AES-256-GCM envelope encryption with tenant-bound AAD).
   - Public keys are published at `/t/:tenantSlug/.well-known/jwks.json` with `iss = <base>/t/:tenantSlug`.
   - Zero-downtime rotation transitions `ACTIVE` $\rightarrow$ `VERIFY_ONLY` ($\ge 10\text{ min}$ grace window $> 2\times$ max token TTL) $\rightarrow$ `RETIRED`.
   - Verifiers strictly whitelist `algorithms: ['EdDSA']` in `jose` v6, eliminating `alg: none` and key-confusion attacks.
2. **Sender-Constrained Tokens via DPoP (`RFC 9449`)**:
   - Agents may (or must, when `require_dpop = true`) attach a `DPoP` proof JWT. The broker binds `cnf.jkt` into the minted 5-minute JWT so stolen bearer strings cannot be replayed without the agent's private key.
3. **Structural SAML Pre-Validation Guard**:
   - Before invoking XMLDSig verification, raw SAML XML MUST pass structural checks: reject `<!DOCTYPE` / `<!ENTITY` (anti-XXE), reject $> 1$ `<Assertion>` elements, reject duplicate `ID` attributes, and extract claims exclusively from the exact DOM node whose `ID` matches the verified `<ds:Reference URI="#...">`.

## Consequences
- **Positive**: Tenant-isolated blast radius, sub-millisecond Ed25519 signing, proof-of-possession theft resistance, and defense-in-depth against XML parser bypasses.
- **Trade-off**: Per-tenant issuers require Resource Servers to know or discover (via RFC 9728) the tenant issuer URL.

