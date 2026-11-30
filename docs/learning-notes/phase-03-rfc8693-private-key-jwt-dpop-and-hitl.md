# Learning Notes — Phase 3 (Go 1.27): RFC 8693 Token Exchange, `private_key_jwt`, DPoP & HITL Step-Up

Phase 3 adalah inti operasional dari **Agent Delegation Broker**: bagaimana sebuah AI Agent mengautentikasi dirinya secara kriptografis, menukar otoritas sesi user menjadi 5-minute scoped JWT, mendelegasikan secara aman ke sub-agent (Hop 2), dan melewati gerbang HITL untuk aksi berisiko tinggi.

---

## 1. Mengapa Agent Menggunakan `private_key_jwt` (RFC 7523), Bukan Static Client Secret?
Di `internal/modules/agentregistry/domain/agent.go`:
- Static `client_secret` rawan bocor lewat log, environment variable, atau memory dump dan tidak memiliki masa kedaluwarsa.
- Dengan **RFC 7523 `private_key_jwt`**:
  - Broker hanya menyimpan **public key Ed25519** milik Agent.
  - Setiap kali Agent meminta token exchange, ia menandatangani assertion JWT berumur maks `120s` berisi `iss = sub = client_id`, `aud = <token_endpoint>`, dan **`jti` unik**.
  - Broker mengklaim `jti` tersebut di `ReplayGuardPort` sehingga assertion curian **tidak bisa dipakai ulang sekali pun**.

## 2. Sender-Constrained Tokens via DPoP (RFC 9449)
Apa yang terjadi jika 5-minute JWT tercuri dari memory/log dalam detik ke-10?
- Pada **Bearer token biasa**, penyerang punya 290 detik untuk memakainya dari server lain.
- Dengan **DPoP (RFC 9449)**:
  1. Agent mengirim header `DPoP: <dpop+jwt>` bertanda tangan keypair ephemeral/hardware-nya ke token endpoint.
  2. Broker memverifikasi `typ == "dpop+jwt"`, memastikan embedded `jwk` **TIDAK mengandung parameter private `d`** (RFC 9449 §4.2), memvalidasi `htm`/`htu`/`iat`, dan mengecek `jti` replay.
  3. Broker menyematkan **`cnf: { jkt: "<RFC 7638 SHA-256 thumbprint>" }`** ke dalam 5-minute JWT (`token_type: "DPoP"`).
  4. Saat memanggil MCP Resource Server, penyerang yang hanya mencuri string JWT akan langsung ditolak `401` karena ia tidak memiliki private key DPoP untuk membuat bukti `ath` (SHA-256 access token hash) yang cocok dengan `cnf.jkt`!

## 3. Hop 1 vs Hop 2 Sub-Delegation (`RFC 8693` + Nested `act`)
Di `internal/modules/delegation/application/exchange_token.go`:
- **Hop 1**: User Alice $\rightarrow$ `finance-orchestrator` (`delegation_depth: 1`, TTL mis. `180s`, scope `invoices:read reports:summary`).
- **Hop 2**: `finance-orchestrator` menyerahkan JWT 5 menitnya sebagai `subject_token` ke `invoice-reader` (`delegation_depth: 2`).
  - Broker memverifikasi tanda tangan Ed25519 + **cek revocation live** pada token induk.
  - Scope child di-intersect dengan scope token induk (tidak bisa menaikkan scope!).
  - Expiry child di-clamp ketat: `exp_child <= min(parent_exp, now + 300s)` (tidak bisa memperpanjang umur!).
  - Klaim `act` bersarang: `{ sub: "agent:invoice-reader", delegation_depth: 2, act: { sub: "agent:finance-orchestrator", delegation_depth: 1 } }`.

## 4. Human-in-the-Loop (HITL) Step-Up & Anti-TOCTOU CAS (`OWASP LLM06:2025` / `ASI02:2026`)
- Meminta scope bertanda `HIGH_RISK` (mis. `payments:transfer`) ditolak dengan `403 HITL_APPROVAL_REQUIRED`.
- Hanya human owner dari grant tersebut (`grant.SubjectSub == approvingUserSub`) yang boleh menyetujui request HITL (berumur 2 menit).
- Saat token exchange dijalankan, konsumsi approval memakai operasi atomik **`MarkConsumedOnce`** (*Compare-And-Swap* `APPROVED` $\rightarrow$ `CONSUMED`) sehingga 2 goroutine/request paralel tidak bisa menggandakan 1 persetujuan manusia!

