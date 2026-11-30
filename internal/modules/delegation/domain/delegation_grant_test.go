package domain_test

import (
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

func makeGrant(fixedNow time.Time) *domain.DelegationGrant {
	return &domain.DelegationGrant{
		ID:                 "019a2f45-aaaa-7bbb-8ccc-dddddddddddd",
		TenantID:           "019a2f00-0001-7000-8000-000000000001",
		UserSessionID:      "019a2f40-1122-7333-8444-555555555555",
		SubjectSub:         "usr_alice@acme.corp",
		AgentID:            "019a2f10-0001-7000-8000-000000000001",
		AgentClientID:      "finance-copilot",
		ChainDepth:         1,
		AllowSubDelegation: false,
		DelegatedScopes:    []string{"invoices:read", "reports:summary", "payments:transfer"},
		TargetAudience:     "urn:mcp:finance-tools",
		Status:             domain.GrantStatusActive,
		ExpiresAt:          fixedNow.Add(time.Hour),
		Version:            1,
	}
}

func makeMintInput(fixedNow time.Time) domain.MintTokenRequestInput {
	return domain.MintTokenRequestInput{
		Now:                  fixedNow,
		RequestedTTLSeconds:  300,
		RequestedAudience:    "urn:mcp:finance-tools",
		RequestedScopes:      []string{"invoices:read"},
		UserSessionActive:    true,
		UserSessionScopes:    []string{"invoices:read", "reports:summary", "payments:transfer"},
		AgentMaxScopes:       []string{"invoices:read", "reports:summary", "payments:transfer"},
		AgentRequireDPoP:     false,
		TenantAllowedScopes:  []string{"invoices:read", "reports:summary", "payments:transfer"},
		TenantHighRiskScopes: []string{"payments:transfer"},
	}
}

func TestDelegationGrant_Hop1AndTTLBounds(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	grant := makeGrant(fixedNow)

	// 2. ACT
	spec, err := grant.EvaluateTokenMint(makeMintInput(fixedNow))

	tooLongIn := makeMintInput(fixedNow)
	tooLongIn.RequestedTTLSeconds = 301
	_, tooLongErr := grant.EvaluateTokenMint(tooLongIn)

	tooShortIn := makeMintInput(fixedNow)
	tooShortIn.RequestedTTLSeconds = 9
	_, tooShortErr := grant.EvaluateTokenMint(tooShortIn)

	// 3. ASSERT
	if err != nil {
		t.Fatalf("expected valid 300s Hop 1 mint, got %v", err)
	}
	if spec.EffectiveTTLSeconds != 300 || spec.ActorChain.Sub != "agent:finance-copilot" || spec.ActorChain.DelegationDepth != 1 {
		t.Fatalf("unexpected token spec: %+v", spec)
	}
	if tooLongErr == nil || tooLongErr.Code != "INVALID_TOKEN_TTL" {
		t.Fatalf("expected INVALID_TOKEN_TTL for 301s, got %v", tooLongErr)
	}
	if tooShortErr == nil || tooShortErr.Code != "INVALID_TOKEN_TTL" {
		t.Fatalf("expected INVALID_TOKEN_TTL for 9s, got %v", tooShortErr)
	}
}

func TestDelegationGrant_Hop2SubDelegationNonExtendingExpiry(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	grant := makeGrant(fixedNow)
	grant.AllowSubDelegation = true
	parentExp := fixedNow.Add(90 * time.Second)

	in := makeMintInput(fixedNow)
	in.RequestedTTLSeconds = 300
	in.SubDelegation = &domain.SubDelegationContext{
		ChildAgentClientID:   "invoice-reader",
		ParentTokenExpiresAt: parentExp,
		ParentActorChain: domain.ActorClaimNode{
			Sub:             "agent:finance-copilot",
			ClientID:        "finance-copilot",
			DelegationDepth: 1,
		},
	}

	// 2. ACT
	spec, err := grant.EvaluateTokenMint(in)

	// Depth 3 must be rejected
	depth3In := in
	depth3In.SubDelegation = &domain.SubDelegationContext{
		ChildAgentClientID:   "depth3-bot",
		ParentTokenExpiresAt: parentExp,
		ParentActorChain:     domain.ActorClaimNode{Sub: "agent:invoice-reader", ClientID: "invoice-reader", DelegationDepth: 2},
	}
	_, depthErr := grant.EvaluateTokenMint(depth3In)

	// Expired parent must be rejected
	expiredParentIn := in
	expiredParentIn.SubDelegation = &domain.SubDelegationContext{
		ChildAgentClientID:   "invoice-reader",
		ParentTokenExpiresAt: fixedNow.Add(-time.Second),
		ParentActorChain:     domain.ActorClaimNode{Sub: "agent:finance-copilot", ClientID: "finance-copilot", DelegationDepth: 1},
	}
	_, parentExpErr := grant.EvaluateTokenMint(expiredParentIn)

	// Sub-delegation disabled on grant
	strictGrant := makeGrant(fixedNow)
	_, forbiddenErr := strictGrant.EvaluateTokenMint(in)

	// 3. ASSERT
	if err != nil {
		t.Fatalf("expected valid Hop 2 mint, got %v", err)
	}
	if spec.EffectiveTTLSeconds != 90 || !spec.ExpiresAt.Equal(parentExp) {
		t.Fatalf("Hop 2 expiry MUST be clamped to parentExp (90s), got ttl=%d exp=%v", spec.EffectiveTTLSeconds, spec.ExpiresAt)
	}
	if spec.ActorChain.DelegationDepth != 2 || spec.ActorChain.Act == nil || spec.ActorChain.Act.ClientID != "finance-copilot" {
		t.Fatalf("expected nested act chain, got %+v", spec.ActorChain)
	}
	if depthErr == nil || depthErr.Code != "MAX_CHAIN_DEPTH_EXCEEDED" {
		t.Fatalf("expected MAX_CHAIN_DEPTH_EXCEEDED, got %v", depthErr)
	}
	if parentExpErr == nil || parentExpErr.Code != "PARENT_TOKEN_EXPIRED" {
		t.Fatalf("expected PARENT_TOKEN_EXPIRED, got %v", parentExpErr)
	}
	if forbiddenErr == nil || forbiddenErr.Code != "SUB_DELEGATION_FORBIDDEN" {
		t.Fatalf("expected SUB_DELEGATION_FORBIDDEN, got %v", forbiddenErr)
	}
}

func TestDelegationGrant_HITLStepUpDPoPAndRevocation(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	grant := makeGrant(fixedNow)
	validApproval := &domain.HitlApprovalSnapshot{
		ID:                "019a2f99-0001-7000-8000-000000000001",
		DelegationGrantID: grant.ID,
		HighRiskScopes:    []string{"payments:transfer"},
		Status:            "APPROVED",
		ExpiresAt:         fixedNow.Add(2 * time.Minute),
	}

	// 2. ACT
	hrReq := makeMintInput(fixedNow)
	hrReq.RequestedScopes = []string{"invoices:read", "payments:transfer"}
	_, missingHitlErr := grant.EvaluateTokenMint(hrReq)

	hrReqWithApproval := hrReq
	hrReqWithApproval.HitlApproval = validApproval
	hrSpec, hrOkErr := grant.EvaluateTokenMint(hrReqWithApproval)

	consumedTime := fixedNow
	replayedApproval := *validApproval
	replayedApproval.Status = "CONSUMED"
	replayedApproval.ConsumedAt = &consumedTime
	hrReplay := hrReq
	hrReplay.HitlApproval = &replayedApproval
	_, replayErr := grant.EvaluateTokenMint(hrReplay)

	dpopMissing := makeMintInput(fixedNow)
	dpopMissing.AgentRequireDPoP = true
	_, dpopErr := grant.EvaluateTokenMint(dpopMissing)

	wrongAud := makeMintInput(fixedNow)
	wrongAud.RequestedAudience = "urn:mcp:hr-tools"
	_, audErr := grant.EvaluateTokenMint(wrongAud)

	inactiveSess := makeMintInput(fixedNow)
	inactiveSess.UserSessionActive = false
	_, sessErr := grant.EvaluateTokenMint(inactiveSess)

	revokeErr := grant.Revoke("OIDC_BACKCHANNEL_LOGOUT", fixedNow, domain.GrantStatusRevoked)
	events := grant.PullDomainEvents()
	doubleRevokeErr := grant.Revoke("DUP", fixedNow, domain.GrantStatusRevoked)
	_, afterRevokeErr := grant.EvaluateTokenMint(makeMintInput(fixedNow))

	// 3. ASSERT
	if missingHitlErr == nil || missingHitlErr.Code != "HITL_APPROVAL_REQUIRED" {
		t.Fatalf("expected HITL_APPROVAL_REQUIRED, got %v", missingHitlErr)
	}
	if hrOkErr != nil || hrSpec.ConsumedHitlApprovalID != validApproval.ID {
		t.Fatalf("expected HITL-approved mint to succeed, got spec=%+v err=%v", hrSpec, hrOkErr)
	}
	if replayErr == nil || replayErr.Code != "HITL_APPROVAL_INVALID" {
		t.Fatalf("expected HITL_APPROVAL_INVALID on consumed approval replay, got %v", replayErr)
	}
	if dpopErr == nil || dpopErr.Code != "DPOP_PROOF_REQUIRED" {
		t.Fatalf("expected DPOP_PROOF_REQUIRED, got %v", dpopErr)
	}
	if audErr == nil || audErr.Code != "AUDIENCE_MISMATCH" {
		t.Fatalf("expected AUDIENCE_MISMATCH, got %v", audErr)
	}
	if sessErr == nil || sessErr.Code != "SESSION_NOT_ACTIVE" {
		t.Fatalf("expected SESSION_NOT_ACTIVE, got %v", sessErr)
	}
	if revokeErr != nil || grant.Status != domain.GrantStatusRevoked || grant.Version != 2 || len(events) != 1 {
		t.Fatalf("unexpected revoke outcome: err=%v status=%s ver=%d events=%d", revokeErr, grant.Status, grant.Version, len(events))
	}
	if doubleRevokeErr == nil || doubleRevokeErr.Code != "GRANT_ALREADY_REVOKED" {
		t.Fatalf("expected GRANT_ALREADY_REVOKED, got %v", doubleRevokeErr)
	}
	if afterRevokeErr == nil || afterRevokeErr.Code != "GRANT_NOT_ACTIVE" {
		t.Fatalf("expected GRANT_NOT_ACTIVE after revoke, got %v", afterRevokeErr)
	}
}

