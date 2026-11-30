package domain

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

// Mathematical Scope Attenuation Engine — Core Zero-Trust Invariant
//
// Guarantees:
//   IssuedScopes ⊆ (UserIdPScopes ∩ AgentMaxScopes ∩ TenantAllowedScopes ∩ GrantScopes ∩ RequestedScopes)
//
// Security Invariants:
//  1. Wildcard scopes ('*', 'admin:*') are strictly forbidden for AI agent delegation.
//  2. Canonical '<resource>:<action>' format enforced.
//  3. O(1) map lookups (zero O(N*M) nested scans per Rule 11).
//  4. High-risk scopes are explicitly partitioned for HITL step-up enforcement (OWASP LLM06:2025 / ASI02:2026).

var validScopePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,48}:[a-z][a-z0-9._-]{1,48}$`)

type ScopeAttenuationInput struct {
	UserSessionScopes         []string
	AgentMaxScopes            []string
	TenantAllowedScopes       []string
	GrantDelegatedScopes      []string
	RequestedScopes           []string
	HighRiskScopePolicy       []string
	AllowSilentAttenuation    bool
}

type ScopeAttenuationOutcome struct {
	EffectiveScopes          []string
	HighRiskScopes           []string
	StandardScopes           []string
	RejectedEscalationScopes []string
}

func ValidateScopeToken(scope string) (string, *domainerrors.DomainError) {
	normalized := strings.ToLower(strings.TrimSpace(scope))
	if strings.Contains(normalized, "*") {
		return "", domainerrors.New(
			"WILDCARD_SCOPE_FORBIDDEN",
			"Wildcard Scope Forbidden",
			http.StatusUnprocessableEntity,
			fmt.Sprintf("Wildcard scope '%s' is prohibited for AI agent delegation", scope),
			map[string]any{"offending_scope": scope},
		)
	}

	if !validScopePattern.MatchString(normalized) {
		return "", domainerrors.New(
			"INVALID_SCOPE_FORMAT",
			"Invalid Scope Request",
			http.StatusUnprocessableEntity,
			fmt.Sprintf("Scope '%s' does not match canonical '<resource>:<action>' format", scope),
			map[string]any{"offending_scope": scope},
		)
	}

	return normalized, nil
}

func toNormalizedSet(scopes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(scopes))
	for _, raw := range scopes {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s != "" && !strings.Contains(s, "*") {
			set[s] = struct{}{}
		}
	}
	return set
}

func AttenuateScopes(in ScopeAttenuationInput) (*ScopeAttenuationOutcome, *domainerrors.DomainError) {
	if len(in.RequestedScopes) == 0 {
		return nil, domainerrors.New(
			"EMPTY_EFFECTIVE_SCOPE",
			"Invalid Scope Request",
			http.StatusUnprocessableEntity,
			"At least one explicit scope must be requested for agent delegation",
			nil,
		)
	}

	normalizedRequested := make([]string, 0, len(in.RequestedScopes))
	seen := make(map[string]struct{}, len(in.RequestedScopes))
	for _, raw := range in.RequestedScopes {
		valid, err := ValidateScopeToken(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[valid]; !dup {
			seen[valid] = struct{}{}
			normalizedRequested = append(normalizedRequested, valid)
		}
	}

	userSet := toNormalizedSet(in.UserSessionScopes)
	agentSet := toNormalizedSet(in.AgentMaxScopes)
	tenantSet := toNormalizedSet(in.TenantAllowedScopes)
	grantSet := toNormalizedSet(in.GrantDelegatedScopes)
	highRiskSet := toNormalizedSet(in.HighRiskScopePolicy)

	effective := make([]string, 0, len(normalizedRequested))
	rejected := make([]string, 0)

	for _, scope := range normalizedRequested {
		_, okUser := userSet[scope]
		_, okAgent := agentSet[scope]
		_, okTenant := tenantSet[scope]
		_, okGrant := grantSet[scope]
		if okUser && okAgent && okTenant && okGrant {
			effective = append(effective, scope)
		} else {
			rejected = append(rejected, scope)
		}
	}

	if !in.AllowSilentAttenuation && len(rejected) > 0 {
		return nil, domainerrors.New(
			"SCOPE_ESCALATION_DENIED",
			"Scope Escalation Denied",
			http.StatusForbidden,
			fmt.Sprintf("Requested scopes exceed delegated authority boundary: %s", strings.Join(rejected, ", ")),
			map[string]any{"rejected_scopes": rejected},
		)
	}

	if len(effective) == 0 {
		return nil, domainerrors.New(
			"EMPTY_EFFECTIVE_SCOPE",
			"Invalid Scope Request",
			http.StatusForbidden,
			"No requested scopes survived mathematical scope attenuation",
			map[string]any{"rejected_scopes": rejected},
		)
	}

	slices.Sort(effective)
	highRisk := make([]string, 0)
	standard := make([]string, 0, len(effective))
	for _, scope := range effective {
		if _, isHigh := highRiskSet[scope]; isHigh {
			highRisk = append(highRisk, scope)
		} else {
			standard = append(standard, scope)
		}
	}

	return &ScopeAttenuationOutcome{
		EffectiveScopes:          effective,
		HighRiskScopes:           highRisk,
		StandardScopes:           standard,
		RejectedEscalationScopes: rejected,
	}, nil
}

