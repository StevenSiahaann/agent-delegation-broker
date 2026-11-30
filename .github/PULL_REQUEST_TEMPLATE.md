## Summary of Changes
<!-- Describe concisely what security/business problem is solved and the approach taken -->

### Change Type
- [ ] `feat`: New API or protocol capability
- [ ] `fix`: Bug fix or defect resolution
- [ ] `perf`: Performance or latency optimization
- [ ] `refactor`: Internal restructuring (no external behavior change)
- [ ] `sec`: Security hardening or vulnerability remediation
- [ ] `chore`: Build tooling, dependencies, or CI/CD update

### Related Issue
- Issue: #

---

## Quality & Security Checklist

- [ ] **Zero Hardcoded Secrets**: No API keys, private keys, or credentials committed.
- [ ] **Tenant Isolation & SQL Safety**: Parameterized `pgx` queries and PostgreSQL `FORCE ROW LEVEL SECURITY` preserved.
- [ ] **Module Boundaries**: Clean boundaries across `identitybridge`, `agentregistry`, `delegation`, `revocation`, and `audit` respected.
- [ ] **Verification**: `make verify` (`go vet ./...`, `go test -race -cover`, and static binary build) passes cleanly.
