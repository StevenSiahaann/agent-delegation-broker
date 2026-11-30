# Learning Notes — Phase 1 (Go 1.27): Cryptography, PostgreSQL 18 `FORCE RLS` & Scope Attenuation

Catatan arsitektur ini mendokumentasikan *"mengapa"* di balik setiap komponen Phase 1 dalam implementasi Go 1.27.

---

## 1. Mengapa AES-256-GCM Wajib Memakai AAD (`tenantId:purpose`)?
Di `internal/shared/crypto/aesgcm.go`, enkripsi memakai `crypto/aes` + `cipher.NewGCM` dengan fresh 96-bit CSPRNG nonce dan **wajib AAD (Additional Authenticated Data)** seperti `tenant-a:signing_key`.
- **Serangan yang dicegah (*Ciphertext Transplant*)**: Jika penyerang menyalin kolom `encrypted_private_jwk` milik Tenant A ke baris milik Tenant B, dekripsi dengan AAD Tenant B langsung gagal (`ErrAuthFailed`) karena tag GCM ikut mengautentikasi AAD!
- **Zero-Downtime Key Rotation**: Wire format `v1:<nonce>:<ciphertext+tag>` memungkinkan key `v2` mengenkripsi secret baru sementara key `v1` tetap bisa mendekripsi baris lama selama migrasi bertahap.

## 2. SSRF Defense dengan Go `net/netip` + `Addr.Unmap()`
Di `internal/shared/security/ssrf.go`:
- Penyerang sering membypass filter IPv4 sederhana menggunakan **IPv4-mapped IPv6** seperti `https://[::ffff:169.254.169.254]/latest/meta-data/`.
- `netip.Addr.Unmap()` di standard library Go secara deterministik mengonversi IPv4-mapped IPv6 kembali ke bentuk IPv4 murni sebelum dicocokkan terhadap prefix `169.254.0.0/16`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` (AWS IMDSv2 `fd00:ec2::254`), dll.

## 3. Mengapa `ENABLE ROW LEVEL SECURITY` Saja Tidak Cukup?
Pada `migrations/0001_initial_broker_schema.sql` dan `internal/infrastructure/database/rls_pool.go`:
1. **`FORCE ROW LEVEL SECURITY`** diaktifkan pada seluruh tabel multi-tenant.
2. **Pemisahan DB Role**: `broker_migrator` untuk DDL, sedangkan runtime memakai `broker_app` dengan **`NOBYPASSRLS`** dan hanya diberi `SELECT, INSERT` pada `audit_logs` (**append-only keras**).
3. **`set_config('app.current_tenant_id', $1, true)`**: Parameter `is_local = true` membatasi context tenant hanya pada 1 transaksi `pgx.Tx` — aman 100% di belakang PgBouncer transaction pooling.

## 4. Per-Tenant Ed25519 JWKS di Atas Pure `crypto/ed25519`
Di `internal/modules/delegation/domain/signing_key_ring.go`:
- Dibangun langsung di atas Go stdlib `crypto/ed25519` + `sync.RWMutex` — **nol celah `alg: none` atau key-confusion** karena verifier hanya menerima `alg == "EdDSA"` dan `typ == "at+jwt"` (RFC 9068).
- `ComputeEd25519Thumbprint` menghitung RFC 7638 SHA-256 JWK Thumbprint secara eksak untuk klaim `cnf.jkt` (DPoP RFC 9449).
- Zero-downtime rotation: key lama bertransisi ke `VERIFY_ONLY` minimal 10 menit ($\ge 2\times$ max token TTL 5 menit) sebelum `RETIRED`.

## 5. Invariant Matematis Scope Attenuation & Sub-Delegation
Di `internal/modules/delegation/domain/scope_attenuator.go` dan `delegation_grant.go`:
- **Intersection 5 Lapis ($O(1)$ map lookup)**: $\text{Effective} = \text{User} \cap \text{AgentMax} \cap \text{TenantAllowed} \cap \text{Grant} \cap \text{Requested}$. Wildcard (`*`, `admin:*`) ditolak keras.
- **Non-Extending Sub-Delegation (Hop 2)**: `exp_child = min(exp_parent, now + ttl)` dengan batas `chain_depth <= 2` dan `act` bersarang.
- **HITL Step-Up Gate (`LLM06:2025` / `ASI02:2026`)**: Scope `HIGH_RISK` wajib memiliki `HitlApproval` berstatus `APPROVED`, cocok `grantID`, belum expired, dan `ConsumedAt == nil` (sekali pakai).
