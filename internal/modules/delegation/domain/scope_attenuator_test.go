package domain_test

import (
	"slices"
	"testing"

	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

func TestAttenuateScopes_IntersectionSortingAndHighRiskPartition(t *testing.T) {
	// 1. ARRANGE
	base := domain.ScopeAttenuationInput{
		UserSessionScopes:    []string{"invoices:read", "invoices:write", "payments:transfer", "reports:summary"},
		AgentMaxScopes:       []string{"invoices:read", "reports:summary", "payments:transfer"},
		TenantAllowedScopes:  []string{"invoices:read", "reports:summary", "payments:transfer", "admin:delete"},
		GrantDelegatedScopes: []string{"invoices:read", "reports:summary", "payments:transfer"},
		HighRiskScopePolicy:  []string{"payments:transfer", "admin:delete"},
		RequestedScopes:      []string{"REPORTS:SUMMARY", "invoices:read", "invoices:read", "payments:transfer"},
	}

	// 2. ACT
	outcome, err := domain.AttenuateScopes(base)

	// 3. ASSERT
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if !slices.Equal(outcome.EffectiveScopes, []string{"invoices:read", "payments:transfer", "reports:summary"}) {
		t.Fatalf("unexpected effective scopes: %v", outcome.EffectiveScopes)
	}
	if !slices.Equal(outcome.HighRiskScopes, []string{"payments:transfer"}) {
		t.Fatalf("unexpected high-risk scopes: %v", outcome.HighRiskScopes)
	}
	if !slices.Equal(outcome.StandardScopes, []string{"invoices:read", "reports:summary"}) {
		t.Fatalf("unexpected standard scopes: %v", outcome.StandardScopes)
	}
}

func TestAttenuateScopes_RejectsEscalationWildcardsAndInvalidFormats(t *testing.T) {
	// 1. ARRANGE
	base := domain.ScopeAttenuationInput{
		UserSessionScopes:    []string{"invoices:read", "invoices:write"},
		AgentMaxScopes:       []string{"invoices:read"},
		TenantAllowedScopes:  []string{"invoices:read", "invoices:write"},
		GrantDelegatedScopes: []string{"invoices:read"},
		HighRiskScopePolicy:  []string{"admin:delete"},
	}

	// 2. ACT
	esc := base
	esc.RequestedScopes = []string{"invoices:read", "invoices:write"}
	_, escErr := domain.AttenuateScopes(esc)

	silent := esc
	silent.AllowSilentAttenuation = true
	silentOutcome, silentErr := domain.AttenuateScopes(silent)

	wild := base
	wild.RequestedScopes = []string{"invoices:*"}
	_, wildErr := domain.AttenuateScopes(wild)

	badFmt := base
	badFmt.RequestedScopes = []string{"no_colon_scope"}
	_, badFmtErr := domain.AttenuateScopes(badFmt)

	emptyReq := base
	emptyReq.RequestedScopes = nil
	_, emptyErr := domain.AttenuateScopes(emptyReq)

	zeroSurvivors := base
	zeroSurvivors.RequestedScopes = []string{"invoices:write"}
	zeroSurvivors.AllowSilentAttenuation = true
	_, zeroErr := domain.AttenuateScopes(zeroSurvivors)

	// 3. ASSERT
	if escErr == nil || escErr.Code != "SCOPE_ESCALATION_DENIED" || escErr.Status != 403 {
		t.Fatalf("expected 403 SCOPE_ESCALATION_DENIED, got %v", escErr)
	}
	if silentErr != nil || !slices.Equal(silentOutcome.EffectiveScopes, []string{"invoices:read"}) || !slices.Equal(silentOutcome.RejectedEscalationScopes, []string{"invoices:write"}) {
		t.Fatalf("silent attenuation failed: outcome=%+v err=%v", silentOutcome, silentErr)
	}
	if wildErr == nil || wildErr.Code != "WILDCARD_SCOPE_FORBIDDEN" {
		t.Fatalf("expected WILDCARD_SCOPE_FORBIDDEN, got %v", wildErr)
	}
	if badFmtErr == nil || badFmtErr.Code != "INVALID_SCOPE_FORMAT" {
		t.Fatalf("expected INVALID_SCOPE_FORMAT, got %v", badFmtErr)
	}
	if emptyErr == nil || emptyErr.Code != "EMPTY_EFFECTIVE_SCOPE" {
		t.Fatalf("expected EMPTY_EFFECTIVE_SCOPE, got %v", emptyErr)
	}
	if zeroErr == nil || zeroErr.Code != "EMPTY_EFFECTIVE_SCOPE" {
		t.Fatalf("expected EMPTY_EFFECTIVE_SCOPE for zero survivors, got %v", zeroErr)
	}
}

