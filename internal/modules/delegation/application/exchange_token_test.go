package application_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	delinfra "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/infrastructure"
	idinfra "github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/infrastructure"
)

type stubSessionLookup struct {
	sessions map[string]*application.SessionSnapshot
}

func (s *stubSessionLookup) GetSessionSnapshot(_ context.Context, tenantID, sessionID string, _ time.Time) (*application.SessionSnapshot, error) {
	return s.sessions[tenantID+":"+sessionID], nil
}

type stubRevocationChecker struct {
	revoked bool
	reason  string
}

func (r *stubRevocationChecker) CheckRevocation(_ context.Context, _ application.RevocationCheckInput) (application.RevocationStatus, error) {
	return application.RevocationStatus{Revoked: r.revoked, Reason: r.reason}, nil
}

func TestDelegationBroker_Hop1DPoPHop2SubDelegationAndHITLGate(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	now := fixedNow
	nowFn := func() time.Time { return now }

	tenantID := "019a2f00-0001-7000-8000-000000000001"
	issuerURI := "https://broker.acme.corp/t/acme"
	tokenEndpoint := issuerURI + "/oauth/token"
	audience := "urn:mcp:finance-tools"

	store := delinfra.NewInMemoryDelegationStore()
	hitlRepo := delinfra.NewInMemoryHitlRepo()
	replayCache := idinfra.NewInMemoryReplayCache(nowFn)
	revChecker := &stubRevocationChecker{}

	store.PutTenant(application.TenantPolicySnapshot{
		TenantID:        tenantID,
		Slug:            "acme",
		RevocationEpoch: 1,
		AllowedScopes:   []string{"invoices:read", "reports:summary", "payments:transfer"},
		HighRiskScopes:  []string{"payments:transfer"},
		Active:          true,
	})

	keyRing := domain.NewTenantSigningKeyRing(tenantID, issuerURI)
	if _, err := keyRing.GenerateAndActivateKey(fixedNow); err != nil {
		t.Fatalf("GenerateAndActivateKey: %v", err)
	}
	store.PutKeyRing(tenantID, keyRing)

	// Register Orchestrator Agent (Hop 1, requires DPoP) and Sub-Agent (Hop 2)
	orchPub, orchPriv, _ := ed25519.GenerateKey(rand.Reader)
	subPub, subPriv, _ := ed25519.GenerateKey(rand.Reader)
	dpopPub, dpopPriv, _ := ed25519.GenerateKey(rand.Reader)
	expectedJKT := domain.ComputeEd25519Thumbprint(dpopPub)

	store.RegisterAgent(agentdomain.AgentIdentity{
		ID:               "agent-orch-1",
		TenantID:         tenantID,
		ClientID:         "finance-orchestrator",
		DisplayName:      "Finance Orchestrator",
		PublicKey:        orchPub,
		MaxAllowedScopes: []string{"invoices:read", "reports:summary", "payments:transfer"},
		AllowedAudiences: []string{audience},
		RequireDPoP:      true,
		Status:           agentdomain.AgentStatusActive,
	})
	store.RegisterAgent(agentdomain.AgentIdentity{
		ID:               "agent-sub-2",
		TenantID:         tenantID,
		ClientID:         "invoice-reader",
		DisplayName:      "Invoice Reader Sub-Agent",
		PublicKey:        subPub,
		MaxAllowedScopes: []string{"invoices:read"},
		AllowedAudiences: []string{audience},
		RequireDPoP:      false,
		Status:           agentdomain.AgentStatusActive,
	})

	sessionLookup := &stubSessionLookup{
		sessions: map[string]*application.SessionSnapshot{
			tenantID + ":sess-alice-1": {
				SessionID:     "sess-alice-1",
				TenantID:      tenantID,
				ExternalSub:   "usr_alice@acme.corp",
				GrantedScopes: []string{"invoices:read", "reports:summary", "payments:transfer"},
				Active:        true,
				ExpiresAt:     fixedNow.Add(8 * time.Hour),
			},
		},
	}

	svc := application.NewDelegationBrokerService(
		store, sessionLookup, store, store, hitlRepo, store, store, revChecker, replayCache, store, nowFn,
	)

	// 2. ACT — Step A: User creates delegation grant (allowing Hop 2 sub-delegation)
	grant, domErr, sysErr := svc.CreateDelegationGrant(context.Background(), application.CreateGrantInput{
		TenantID:           tenantID,
		UserSessionID:      "sess-alice-1",
		AgentClientID:      "finance-orchestrator",
		TargetAudience:     audience,
		DelegatedScopes:    []string{"invoices:read", "reports:summary", "payments:transfer"},
		AllowSubDelegation: true,
		Duration:           time.Hour,
	})
	if domErr != nil || sysErr != nil || grant == nil {
		t.Fatalf("CreateDelegationGrant failed: dom=%v sys=%v", domErr, sysErr)
	}

	// Step B: Hop 1 RFC 8693 Token Exchange with private_key_jwt + DPoP (180s TTL)
	orchAssertion, _, _ := agentdomain.SignClientAssertion("finance-orchestrator", tokenEndpoint, orchPriv, now)
	orchDPoP, _, _ := agentdomain.SignDPoPProof("POST", tokenEndpoint, "", dpopPriv, now)

	hop1Out, domErr, sysErr := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:            tenantID,
		TokenEndpointURL:    tokenEndpoint,
		GrantType:           application.GrantTypeTokenExchange,
		ClientID:            "finance-orchestrator",
		ClientAssertion:     orchAssertion,
		DPoPProof:           orchDPoP,
		DelegationGrantID:   grant.ID,
		RequestedAudience:   audience,
		RequestedScopes:     []string{"invoices:read", "reports:summary"},
		RequestedTTLSeconds: 180,
	})
	if domErr != nil || sysErr != nil || hop1Out == nil {
		t.Fatalf("Hop 1 ExchangeDelegationToken failed: dom=%v sys=%v", domErr, sysErr)
	}
	if hop1Out.TokenType != "DPoP" || hop1Out.ExpiresIn != 180 {
		t.Fatalf("expected DPoP token with 180s TTL, got %+v", hop1Out)
	}

	hop1Claims, vErr := keyRing.VerifyDelegationToken(hop1Out.AccessToken, audience, now)
	if vErr != nil || hop1Claims.Cnf == nil || hop1Claims.Cnf.JKT != expectedJKT {
		t.Fatalf("Hop 1 JWT verification or DPoP cnf.jkt mismatch: claims=%+v err=%v", hop1Claims, vErr)
	}

	// Attack: Replaying exact client_assertion MUST fail (401 REPLAY_DETECTED)
	_, replayAssertErr, _ := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:          tenantID,
		TokenEndpointURL:  tokenEndpoint,
		GrantType:         application.GrantTypeTokenExchange,
		ClientID:          "finance-orchestrator",
		ClientAssertion:   orchAssertion,
		DPoPProof:         orchDPoP,
		DelegationGrantID: grant.ID,
		RequestedAudience: audience,
		RequestedScopes:   []string{"invoices:read"},
	})
	if replayAssertErr == nil || replayAssertErr.Code != "REPLAY_DETECTED" {
		t.Fatalf("expected REPLAY_DETECTED for reused client_assertion, got %v", replayAssertErr)
	}

	// Step C: Advance 60s -> Hop 2 Sub-Agent exchanges Hop 1 JWT requesting 300s -> MUST be clamped to remaining 120s!
	now = now.Add(60 * time.Second)
	subAssertion, _, _ := agentdomain.SignClientAssertion("invoice-reader", tokenEndpoint, subPriv, now)
	hop2Out, domErr, sysErr := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:            tenantID,
		TokenEndpointURL:    tokenEndpoint,
		GrantType:           application.GrantTypeTokenExchange,
		ClientID:            "invoice-reader",
		ClientAssertion:     subAssertion,
		SubjectToken:        hop1Out.AccessToken,
		SubjectTokenType:    application.TokenTypeAccessToken,
		RequestedAudience:   audience,
		RequestedScopes:     []string{"invoices:read"},
		RequestedTTLSeconds: 300,
	})
	if domErr != nil || sysErr != nil || hop2Out == nil {
		t.Fatalf("Hop 2 sub-delegation failed: dom=%v sys=%v", domErr, sysErr)
	}
	if hop2Out.ExpiresIn != 120 {
		t.Fatalf("Hop 2 TTL MUST be clamped to parent's remaining 120s, got %d", hop2Out.ExpiresIn)
	}
	hop2Claims, _ := keyRing.VerifyDelegationToken(hop2Out.AccessToken, audience, now)
	if hop2Claims.Act.DelegationDepth != 2 || hop2Claims.Act.Act == nil || hop2Claims.Act.Act.ClientID != "finance-orchestrator" {
		t.Fatalf("expected nested Hop 2 act chain, got %+v", hop2Claims.Act)
	}

	// Step D: HITL Step-Up Gate for HIGH_RISK scope (`payments:transfer`)
	orchAssertHR1, _, _ := agentdomain.SignClientAssertion("finance-orchestrator", tokenEndpoint, orchPriv, now)
	orchDPoPHR1, _, _ := agentdomain.SignDPoPProof("POST", tokenEndpoint, "", dpopPriv, now)
	_, hitlReqErr, _ := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:          tenantID,
		TokenEndpointURL:  tokenEndpoint,
		GrantType:         application.GrantTypeTokenExchange,
		ClientID:          "finance-orchestrator",
		ClientAssertion:   orchAssertHR1,
		DPoPProof:         orchDPoPHR1,
		DelegationGrantID: grant.ID,
		RequestedAudience: audience,
		RequestedScopes:   []string{"payments:transfer"},
	})
	if hitlReqErr == nil || hitlReqErr.Code != "HITL_APPROVAL_REQUIRED" {
		t.Fatalf("expected HITL_APPROVAL_REQUIRED, got %v", hitlReqErr)
	}

	approval, _, _ := svc.RequestHitlApproval(context.Background(), tenantID, grant.ID, []string{"payments:transfer"})
	// Another user trying to approve Alice's HITL MUST fail
	_, wrongApproverErr, _ := svc.ApproveHitl(context.Background(), tenantID, approval.ID, "usr_mallory@acme.corp")
	if wrongApproverErr == nil || wrongApproverErr.Code != "HITL_APPROVER_MISMATCH" {
		t.Fatalf("expected HITL_APPROVER_MISMATCH, got %v", wrongApproverErr)
	}
	// Alice approves -> 1st high-risk exchange succeeds
	_, approveErr, _ := svc.ApproveHitl(context.Background(), tenantID, approval.ID, "usr_alice@acme.corp")
	if approveErr != nil {
		t.Fatalf("ApproveHitl failed: %v", approveErr)
	}

	orchAssertHR2, _, _ := agentdomain.SignClientAssertion("finance-orchestrator", tokenEndpoint, orchPriv, now)
	orchDPoPHR2, _, _ := agentdomain.SignDPoPProof("POST", tokenEndpoint, "", dpopPriv, now)
	hrOut, domErr, sysErr := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:          tenantID,
		TokenEndpointURL:  tokenEndpoint,
		GrantType:         application.GrantTypeTokenExchange,
		ClientID:          "finance-orchestrator",
		ClientAssertion:   orchAssertHR2,
		DPoPProof:         orchDPoPHR2,
		DelegationGrantID: grant.ID,
		RequestedAudience: audience,
		RequestedScopes:   []string{"payments:transfer"},
		HitlApprovalID:    approval.ID,
	})
	if domErr != nil || sysErr != nil || hrOut == nil {
		t.Fatalf("HITL-approved exchange should succeed, got dom=%v sys=%v", domErr, sysErr)
	}

	// Replaying the consumed HITL approval MUST fail!
	orchAssertHR3, _, _ := agentdomain.SignClientAssertion("finance-orchestrator", tokenEndpoint, orchPriv, now)
	orchDPoPHR3, _, _ := agentdomain.SignDPoPProof("POST", tokenEndpoint, "", dpopPriv, now)
	_, hitlReplayErr, _ := svc.ExchangeDelegationToken(context.Background(), application.ExchangeTokenInput{
		TenantID:          tenantID,
		TokenEndpointURL:  tokenEndpoint,
		GrantType:         application.GrantTypeTokenExchange,
		ClientID:          "finance-orchestrator",
		ClientAssertion:   orchAssertHR3,
		DPoPProof:         orchDPoPHR3,
		DelegationGrantID: grant.ID,
		RequestedAudience: audience,
		RequestedScopes:   []string{"payments:transfer"},
		HitlApprovalID:    approval.ID,
	})
	if hitlReplayErr == nil || hitlReplayErr.Code != "HITL_APPROVAL_INVALID" {
		t.Fatalf("expected HITL_APPROVAL_INVALID on consumed approval replay, got %v", hitlReplayErr)
	}

	// 3. ASSERT: Audit trail recorded all critical decisions
	if len(store.Audits()) < 5 {
		t.Fatalf("expected immutable audit records for grant, hitl, denials, and mints, got %d", len(store.Audits()))
	}
}

