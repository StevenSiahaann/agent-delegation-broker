# Learning Notes — Phase 5 (Go 1.27): MCP Authorization (RFC 9728), HTTP Wiring & End-to-End Red-Team

Phase 5 menyatukan seluruh modul (`identitybridge`, `agentregistry`, `delegation`, `revocation`, `audit`) ke dalam server HTTP produksi beserta **Demo MCP Protected Resource Server** dan **End-to-End Red-Team Suite**.

---

## 1. Bagaimana MCP Client Menemukan Broker Secara Dinamis (RFC 9728)?
Di `examples/demoresource/mcp_server.go`:
1. Saat MCP Client memanggil `POST /mcp/tools/read_invoice` tanpa token, MCP Resource Server merespons **`401 Unauthorized`** dengan header:
   `WWW-Authenticate: Bearer resource_metadata="https://<mcp-host>/.well-known/oauth-protected-resource", scope="invoices:read"`
2. Client mengambil metadata RFC 9728 dari `/.well-known/oauth-protected-resource` untuk mengetahui **Authorization Server (`authorization_servers`)** yang dipercaya, `resource` audience URI, dan algoritma DPoP yang didukung (`EdDSA`).
3. Client tidak perlu hardcode URL Broker untuk setiap tool server!

## 2. Alur Pertahanan Berlapis di Sisi Resource Server (`requireToolAuth`)
Setiap panggilan tool melewati 4 gerbang keras sebelum bisnis logic dieksekusi:
1. **Authenticated Live Introspection (`POST /t/{tenant}/oauth/introspect`)**: Resource Server mengautentikasi dirinya dengan `private_key_jwt` ke Broker $\rightarrow$ Broker memverifikasi tanda tangan Ed25519 + `aud === rs.AudienceURI` + status revocation Fail-Closed!
2. **Sender-Constrained DPoP Enforcement (`RFC 9449`)**: Jika token memiliki `cnf.jkt`, Resource Server mewajibkan skema `Authorization: DPoP <jwt>` + header `DPoP: <dpop+jwt>` dengan SHA-256 `ath` cocok dengan access token dan thumbprint `jkt == cnf.jkt`. Pencurian string JWT dari log/network menjadi tidak berguna!
3. **Least-Privilege Scope Enforcement**: Tool `transfer_payment` menolak token yang hanya memiliki scope `invoices:read` dengan `403 Forbidden`.
4. **Full Forensic Attribution**: Payload respons & log mencatat **siapa user manusia** (`sub`) dan **rantai AI Agent** (`act`) yang mengeksekusi aksi.

## 3. Verifikasi End-to-End Red-Team (`e2e_redteam_test.go`)
Test menjalankan 3 HTTP server nyata secara bersamaan (`MockEnterpriseIdP`, `BrokerServer`, `DemoMCPResourceServer`) dan memverifikasi:
- RFC 9728 discovery & OpenAPI 3.1 + security headers + W3C `X-Trace-Id`.
- OIDC PKCE + RFC 9207 login $\rightarrow$ pembuatan grant idempoten (`Idempotent-Replayed: true`).
- RFC 8693 Token Exchange dengan `private_key_jwt` + DPoP $\rightarrow$ eksekusi tool sukses (`200 OK`).
- **Red-Team A**: Replay JWT DPoP curian dengan key berbeda $\rightarrow$ **`401`**.
- **Red-Team B**: Eskalasi scope ke tool `transfer_payment` $\rightarrow$ **`403`**.
- **Red-Team C**: Mock IdP mengirim **OpenID SSF/CAEP 1.0 `session-revoked` SET** $\rightarrow$ token yang baru berumur 1 detik langsung diblokir **`401`** di MCP server!

