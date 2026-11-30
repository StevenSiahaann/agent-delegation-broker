#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# HARNESS-VERIFY: 1-Click Deterministic Verification Suite (Go + Enterprise Rules)
# ==============================================================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ERRORS=0

echo -e "${BLUE}====================================================================${NC}"
echo -e "${BLUE}   AUTOMATED AGENT & ARCHITECTURAL VERIFICATION HARNESS (GO)         ${NC}"
echo -e "${BLUE}====================================================================${NC}\n"

# 1. GATE 1: SECRET & CREDENTIAL SCAN
echo -e "${YELLOW}[Gate 1/5] Scanning for hardcoded secrets...${NC}"

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if git grep -I -E "AKIA[0-9A-Z]{16}|(ghp_|gho_|github_pat_)[a-zA-Z0-9_]{20,}|AIza[-0-9A-Za-z_]{35}|sk_live_[a-zA-Z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----" -- ':!.agents/hooks/scripts/' ':!.env.example' >/dev/null 2>&1; then
        echo -e "${RED}[FAIL] Hardcoded secret detected in repository!${NC}"
        git grep -n -I -E "AKIA[0-9A-Z]{16}|(ghp_|gho_|github_pat_)[a-zA-Z0-9_]{20,}|AIza[-0-9A-Za-z_]{35}|sk_live_[a-zA-Z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----" -- ':!.agents/hooks/scripts/' ':!.env.example'
        ERRORS=$((ERRORS + 1))
    else
        echo -e "${GREEN}[PASS] Zero hardcoded secrets detected.${NC}"
    fi
else
    echo -e "${YELLOW}[SKIP] Not a git repository.${NC}"
fi

# 2. GATE 2: ARCHITECTURAL INVARIANTS & TEMPLATE INTEGRITY CHECK
echo -e "\n${YELLOW}[Gate 2/5] Verifying architectural invariants (Go & Templates)...${NC}"
INV_FAIL=0

for GO_DIR in cmd internal; do
    if [[ -d "$GO_DIR" ]]; then
        if grep -r -E --include="*.go" --exclude="*_test.go" "\b(fmt\.Print(ln|f)?|log\.Print(ln|f)?|println)\(" "$GO_DIR" >/dev/null 2>&1; then
            echo -e "${RED}[FAIL] Raw 'fmt.Print*' / 'log.Print*' detected inside '$GO_DIR'! Use structured slog telemetry logger instead.${NC}"
            grep -r -n -E --include="*.go" --exclude="*_test.go" "\b(fmt\.Print(ln|f)?|log\.Print(ln|f)?|println)\(" "$GO_DIR" || true
            INV_FAIL=1
        fi
    fi
done

for CHECK_DIR in src .agents/templates; do
    if [[ -d "$CHECK_DIR" ]]; then
        if grep -r -E --include="*.ts" --include="*.tsx" --exclude="*.test.ts" --exclude="*.spec.ts" "\bconsole\.(log|debug|info|warn|error)\(" "$CHECK_DIR" >/dev/null 2>&1; then
            echo -e "${RED}[FAIL] Raw 'console.*' detected inside '$CHECK_DIR'!${NC}"
            INV_FAIL=1
        fi
        if grep -r -E --include="*.ts" --include="*.tsx" --exclude="*.test.ts" --exclude="*.spec.ts" "(:\s*any\b|<any>|as\s+any\b)" "$CHECK_DIR" >/dev/null 2>&1; then
            echo -e "${RED}[FAIL] Explicit 'any' type detected inside '$CHECK_DIR'!${NC}"
            INV_FAIL=1
        fi
    fi
done

if grep -r -E --include="*.tsx" --include="*.jsx" --include="*.css" \
    --exclude-dir=".agents" \
    --exclude-dir=".claude" \
    --exclude-dir=".cursor" \
    --exclude-dir=".git" \
    --exclude-dir="node_modules" \
    --exclude-dir="dist" \
    --exclude-dir="build" \
    "backdrop-filter:\s*blur|backdrop-blur" . >/dev/null 2>&1; then
    echo -e "${RED}[FAIL] Glassmorphism blur detected! Enforce 100% opaque Solid Surface Layering.${NC}"
    INV_FAIL=1
fi

if [[ "$INV_FAIL" -eq 0 ]]; then
    echo -e "${GREEN}[PASS] Architectural invariants compliant (Zero raw print/console, solid surfaces).${NC}"
else
    ERRORS=$((ERRORS + 1))
fi

# 3. GATE 3: SHELL & JSON CONFIG SYNTAX VALIDATION
echo -e "\n${YELLOW}[Gate 3/5] Validating shell scripts & JSON configurations...${NC}"
SYNTAX_FAIL=0

for script in .agents/hooks/scripts/*.sh .agents/scripts/*.sh; do
    if [[ -f "$script" ]]; then
        if ! bash -n "$script"; then
            echo -e "${RED}[FAIL] Syntax error in shell script: $script${NC}"
            SYNTAX_FAIL=1
        fi
    fi
done

if command -v node >/dev/null 2>&1; then
    if ! node -e '
      const fs = require("fs");
      const files = [
        ".agents/hooks.json",
        ".agents/hooks/hooks.json",
        ".claude/settings.json",
        ".agents/agents/coordinator.json",
        ".agents/agents/security-auditor.json",
        ".agents/agents/ui-craftsman.json",
        ".agents/agents/database-architect.json",
        ".agents/agents/qa-engineer.json",
        ".agents/agents/devops-platform.json"
      ];
      for (const f of files) {
        if (fs.existsSync(f)) JSON.parse(fs.readFileSync(f, "utf8"));
      }
    '; then
        echo -e "${RED}[FAIL] Invalid JSON detected in agent or hook configuration files!${NC}"
        SYNTAX_FAIL=1
    fi
fi

if [[ "$SYNTAX_FAIL" -eq 0 ]]; then
    echo -e "${GREEN}[PASS] All shell scripts and JSON configurations are syntactically valid.${NC}"
else
    ERRORS=$((ERRORS + 1))
fi

# 4. GATE 4: GO STATIC ANALYSIS (go vet)
echo -e "\n${YELLOW}[Gate 4/5] Running Go Static Analysis (go vet)...${NC}"
if [[ -f "go.mod" ]] && command -v go >/dev/null 2>&1; then
    if go vet ./...; then
        echo -e "${GREEN}[PASS] go vet passed with zero warnings.${NC}"
    else
        echo -e "${RED}[FAIL] go vet reported static analysis errors!${NC}"
        ERRORS=$((ERRORS + 1))
    fi
else
    echo -e "${YELLOW}[SKIP] No go.mod found or Go not installed.${NC}"
fi

# 5. GATE 5: AUTOMATED TEST SUITE (-race -cover) & FRAMEWORK SELF-TEST
echo -e "\n${YELLOW}[Gate 5/5] Executing Framework Self-Test & Go Test Suite (-race -cover)...${NC}"
if command -v node >/dev/null 2>&1 && [[ -f ".agents/hooks/scripts/harness-self-test.mjs" ]]; then
    if node .agents/hooks/scripts/harness-self-test.mjs; then
        echo -e "${GREEN}[PASS] Framework core algorithms self-test passed (UUIDv7, PII Scrubber, HMAC, Consistent Hash).${NC}"
    else
        echo -e "${RED}[FAIL] Framework self-test failed!${NC}"
        ERRORS=$((ERRORS + 1))
    fi
fi

if [[ -f "go.mod" ]] && command -v go >/dev/null 2>&1; then
    if go test -race -cover ./internal/... ./cmd/...; then
        echo -e "${GREEN}[PASS] All Go automated tests passed with race detector enabled.${NC}"
    else
        echo -e "${RED}[FAIL] Go test suite failed!${NC}"
        ERRORS=$((ERRORS + 1))
    fi
fi

echo -e "\n${BLUE}====================================================================${NC}"
if [[ "$ERRORS" -eq 0 ]]; then
    echo -e "${GREEN}   VERIFICATION HARNESS RESULT: ALL GATES PASSED (READY FOR PR)     ${NC}"
    echo -e "${BLUE}====================================================================${NC}"
    exit 0
else
    echo -e "${RED}   VERIFICATION HARNESS RESULT: FAILED WITH $ERRORS ERROR(S)       ${NC}"
    echo -e "${RED}   Resolve all violations reported above before committing.         ${NC}"
    echo -e "${BLUE}====================================================================${NC}"
    exit 1
fi
