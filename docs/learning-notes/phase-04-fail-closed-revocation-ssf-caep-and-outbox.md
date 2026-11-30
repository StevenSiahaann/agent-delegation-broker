# Learning Notes — Phase 4 (Go 1.27): 3-Layer Fail-Closed Revocation, OpenID SSF/CAEP 1.0 & Outbox/DLQ

Phase 4 menyelesaikan tantangan terbesar sistem berbasis JWT: **bagaimana mencabut akses AI Agent secara instan ($< 500\text{ms}$) tanpa mengorbankan kecepatan dan tanpa pernah *fail-open* saat Redis down**.

---

## 1. Mengapa Authenticated RFC 7662 Introspection (`aud`-bound)?
Di `internal/modules/revocation/application/revocation_engine.go`:
- Endpoint `/oauth/introspect` **tidak pernah publik** (RFC 7662 §2.1). Setiap MCP / Resource Server wajib mengautentikasi dirinya dengan `private_key_jwt` (RFC 7523 + anti-replay `jti`).
- **Anti Token-Oracle**: Saat `rs-hr` memanggil introspection untuk token yang diterbitkan bagi `rs-finance`, `keyRing.VerifyDelegationToken(token, rs.AudienceURI)` langsung gagal dan mengembalikan `{ active: false }` tanpa membocorkan klaim `sub`, `scope`, atau `act` milik service lain!

## 2. Fail-Closed Chaos Resilience (Redis Outage $\rightarrow$ PostgreSQL Fallback $\rightarrow$ 503)
- Jalur cepat membaca Redis pipeline $O(1)$ (`jti`, `grant`, `session`, `user`, `tenant_epoch`).
- Saat Redis mati (*outage* / timeout), `CheckRevocation` **tidak pernah fail-open** (`active: true`); ia otomatis jatuh ke `authoritative` store (PostgreSQL 18 indexed lookup).
- Bila **keduanya** mati, broker mengembalikan error (`503 Service Unavailable`) — memastikan token yang sudah dicabut **mustahil lolos** bahkan dalam kondisi bencana infrastruktur.

## 3. Empat Jalur Automatic Revocation (Standar Industri 2026)
1. **OIDC Back-Channel Logout 1.0 (`logout_token`)**: Memverifikasi signature Ed25519 + wajib tidak memiliki `nonce` (OIDC BCL §2.4 mencegah *ID token confusion*) + event URI `http://schemas.openid.net/event/backchannel-logout`.
2. **OpenID SSF 1.0 / CAEP 1.0 Final (`application/secevent+jwt`, RFC 8417)**: Standar modern *Continuous Access Evaluation* — menerima event `session-revoked`, `credential-change`, dan `account-disabled` secara real-time.
3. **Signed SCIM / HR Offboarding Webhook (Rule 16)**: `hmac.New(sha256.New)` atas `"<timestamp>.<rawBody>"` dibandingkan dengan `subtle.ConstantTimeCompare` + **replay window ketat 300 detik**.
4. **Tenant Emergency Kill-Switch**: Menaikkan `tenant_revocation_epoch` (`1 -> 2`) dalam 1 operasi atomik — seketika membatalkan **seluruh** token agent yang terbit dengan `t_epoch < 2` tanpa harus memindai jutaan baris token!

## 4. Transactional Inbox, Outbox CloudEvents 1.0 & DLQ (Rule 10 & Rule 16)
- Semua event masuk (BCL, CAEP SET, SCIM Webhook) diklaim di `InboxStorePort` (`(tenantID, producer, eventID)`) sehingga pengiriman ulang *at-least-once* dari IdP direspons idempoten tanpa eksekusi ganda.
- Setiap revocation menerbitkan **CloudEvents 1.0** (`specversion: "1.0"`, W3C `traceparent`) melalui `outbox_events`; event yang gagal dikirim melampaui `maxRetries` dikarantina ke `dead_letter_events` (DLQ).

