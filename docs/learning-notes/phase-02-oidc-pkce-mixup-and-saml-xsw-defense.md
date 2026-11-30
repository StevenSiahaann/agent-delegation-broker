# Learning Notes — Phase 2 (Go 1.27): Enterprise SSO Bridge (OIDC PKCE + RFC 9207 & SAML 2.0 XXE/XSW Defense)

Phase 2 membangun jembatan autentikasi manusia (*Enterprise Identity Bridge*) sebelum AI Agent boleh meminta delegasi token di Phase 3.

---

## 1. OIDC Hardening Sesuai RFC 9700 (OAuth 2.0 Security BCP)
Di `internal/modules/identitybridge/domain/pkce.go` & `application/oidc_bridge.go`:
- **PKCE `S256` Wajib (RFC 7636)**: Metode `plain` dilarang. `code_verifier` 32-byte CSPRNG disimpan di server-side state store dan hanya dikirim saat *back-channel* `POST /oauth/token`, mencegah pencurian authorization code.
- **RFC 9207 Anti OAuth Mix-Up Attack**:
  - *Cara serangannya*: Saat broker terhubung ke banyak Enterprise IdP (Okta, Entra, Google), penyerang mengarahkan browser ke IdP jahat lalu memantulkan callback ke endpoint callback milik IdP jujur.
  - *Pertahanan kita*: Setiap `state` diikat ketat ke `(tenantID, idpConnectionID, expectedIssuer)` DAN callback memvalidasi parameter `iss` (RFC 9207) serta menolak jika `iss` tidak cocok.
- **Anti `alg: none` & Nonce Replay**: Verifikasi `id_token` hanya mengizinkan `EdDSA` dari JWKS milik IdP tersebut, membandingkan `nonce` via `subtle.ConstantTimeCompare`, lalu mengklaim `nonce` sekali pakai di `ReplayCachePort`.

## 2. SAML 2.0: Mengapa Banyak Library Terkena XXE & XSW (e.g., CVE-2025-47949)?
Di `internal/modules/identitybridge/domain/saml_guard.go`:
- **Serangan XXE / Billion Laughs**: Parser XML standar yang memproses `<!DOCTYPE` / `<!ENTITY` dapat membaca file lokal (`/etc/passwd`) atau memicu OOM. Solusi kita: pre-scan menolak `<!DOCTYPE`/`<!ENTITY`, `xml.Directive`, serta membatasi ukuran payload maksimal `256 KiB`.
- **Serangan XML Signature Wrapping (XSW 1–8)**:
  - Penyerang mengambil `<Assertion>` sah bertanda tangan IdP, lalu menyisipkan `<Assertion>` palsu (berisi `NameID=admin`) di posisi lain pada dokumen (mis. sebagai sibling kedua, dibungkus `<Extensions>`, atau menduplikasi atribut `ID`).
  - Validator kriptografi mengecek assertion asli (lolos!), sementara kode aplikasi membaca assertion palsu!
  - **Pertahanan Struktural kita (`validateStrictSAMLStructure`)**:
    1. Tepat **1** `<Response>` root.
    2. Tepat **1** `<Assertion>` di seluruh dokumen, dan **wajib direct child** (`depth == 2`).
    3. **Nol duplikasi atribut `ID`** di seluruh pohon XML.
    4. `<Signature ReferenceURI>` wajib cocok eksak dengan `#<Assertion.ID>`, lalu `NameID`, `SessionIndex`, dan `scopes` diekstrak **eksklusif dari struct assertion yang baru saja diverifikasi**.
- **Anti Replay**: `Assertion.ID` diklaim sekali pakai di `ReplayCachePort` dengan TTL $\ge \text{NotOnOrAfter} + 2\times \text{ClockSkew}$.

## 3. Resilience Upstream IdP (Rule 10 & Rule 13)
Di `internal/modules/identitybridge/infrastructure/circuit_breaker.go`:
- **Circuit Breaker (`CLOSED` $\rightarrow$ `OPEN` $\rightarrow$ `HALF_OPEN`)**: Jika Okta/Entra mengalami outage 502/timeout, broker langsung *fail-fast* untuk login baru tanpa menghabiskan goroutine/socket pool — sementara token exchange & introspection untuk sesi aktif tetap beroperasi normal!
- **Jittered TTL JWKS Cache (+10%–20%)**: Mencegah *thundering herd / cache stampede* ketika ribuan request serentak mendapati JWKS IdP expired di detik yang sama.

