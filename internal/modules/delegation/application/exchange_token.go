package application

import (
	"context"
	"fmt"
	"strings"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	DefaultHitlApprovalTTL = 2 * time.Minute
)

type DelegationBrokerService struct {
	tenants      TenantPolicyProviderPort
	sessions     SessionLookupPort
	agents       AgentLookupPort
	grants       DelegationGrantRepositoryPort
	hitl         HitlApprovalRepositoryPort
	issuedTokens IssuedTokenStorePort
	keyRings     SigningKeyRingProviderPort
	revocation   RevocationCheckPort
	replayGuard  ReplayGuardPort
	audit        AuditRecorderPort
	nowFn        func() time.Time
}

func NewDelegationBrokerService(
	tenants TenantPolicyProviderPort,
	sessions SessionLookupPort,
	agents AgentLookupPort,
	grants DelegationGrantRepositoryPort,
	hitl HitlApprovalRepositoryPort,
	issuedTokens IssuedTokenStorePort,
	keyRings SigningKeyRingProviderPort,
	revocation RevocationCheckPort,
	replayGuard ReplayGuardPort,
	audit AuditRecorderPort,
	nowFn func() time.Time,
) *DelegationBrokerService {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &DelegationBrokerService{
		tenants:      tenants,
		sessions:     sessions,
		agents:       agents,
		grants:       grants,
		hitl:         hitl,
		issuedTokens: issuedTokens,
		keyRings:     keyRings,
		revocation:   revocation,
		replayGuard:  replayGuard,
		audit:        audit,
		nowFn:        nowFn,
	}
}

type CreateGrantInput struct {
	TenantID           string
	UserSessionID      string
	AgentClientID      string
	TargetAudience     string
	DelegatedScopes    []string
	AllowSubDelegation bool
	Duration           time.Duration
}

func (s *DelegationBrokerService) CreateDelegationGrant(
	ctx context.Context,
	in CreateGrantInput,
) (*domain.DelegationGrant, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	policy, err := s.tenants.GetTenantPolicy(ctx, in.TenantID)
	if err != nil {
		return nil, nil, err
	}
	if policy == nil || !policy.Active {
		return nil, domainerrors.Forbidden("TENANT_INACTIVE", "Tenant is not active", nil), nil
	}

	sess, err := s.sessions.GetSessionSnapshot(ctx, in.TenantID, in.UserSessionID, now)
	if err != nil {
		return nil, nil, err
	}
	if sess == nil || !sess.Active {
		return nil, domainerrors.Unauthorized("SESSION_NOT_ACTIVE", "Active enterprise SSO session required to delegate authority"), nil
	}

	agent, err := s.agents.FindAgentByClientID(ctx, in.TenantID, in.AgentClientID)
	if err != nil {
		return nil, nil, err
	}
	if agent == nil || agent.Status != agentdomain.AgentStatusActive {
		return nil, domainerrors.Forbidden("AGENT_NOT_ACTIVE", "Target AI agent is not registered or not active", nil), nil
	}
	if !agent.IsAudienceAllowed(in.TargetAudience) {
		return nil, domainerrors.Forbidden("AUDIENCE_NOT_ALLOWED", "Agent is not permitted to access the requested target audience", nil), nil
	}

	// Validate delegated scopes <= User ∩ AgentMax ∩ TenantAllowed
	attenuation, scopeErr := domain.AttenuateScopes(domain.ScopeAttenuationInput{
		UserSessionScopes:      sess.GrantedScopes,
		AgentMaxScopes:         agent.MaxAllowedScopes,
		TenantAllowedScopes:    policy.AllowedScopes,
		GrantDelegatedScopes:   in.DelegatedScopes,
		RequestedScopes:        in.DelegatedScopes,
		HighRiskScopePolicy:    policy.HighRiskScopes,
		AllowSilentAttenuation: false,
	})
	if scopeErr != nil {
		return nil, scopeErr, nil
	}

	dur := in.Duration
	if dur <= 0 || dur > 24*time.Hour {
		dur = time.Hour
	}
	exp := now.Add(dur)
	if sess.ExpiresAt.Before(exp) {
		exp = sess.ExpiresAt
	}

	grantID, err := uuidv7.New()
	if err != nil {
		return nil, nil, err
	}

	grant := &domain.DelegationGrant{
		ID:                 grantID,
		TenantID:           in.TenantID,
		UserSessionID:      sess.SessionID,
		SubjectSub:         sess.ExternalSub,
		AgentID:            agent.ID,
		AgentClientID:      agent.ClientID,
		ChainDepth:         1,
		AllowSubDelegation: in.AllowSubDelegation,
		DelegatedScopes:    attenuation.EffectiveScopes,
		TargetAudience:     in.TargetAudience,
		Status:             domain.GrantStatusActive,
		ExpiresAt:          exp,
		Version:            1,
	}

	if err := s.grants.Save(ctx, grant); err != nil {
		return nil, nil, fmt.Errorf("save delegation grant: %w", err)
	}

	_ = s.audit.Record(ctx, AuditRecord{
		TenantID:     in.TenantID,
		ActorID:      sess.ExternalSub,
		ActorRole:    "HUMAN_USER",
		Action:       "DELEGATION_GRANT_CREATED",
		ResourceType: "DelegationGrant",
		ResourceID:   grant.ID,
		Diff: map[string]any{
			"agent_client_id": agent.ClientID,
			"audience":        grant.TargetAudience,
			"scopes":          grant.DelegatedScopes,
		},
	})

	return grant, nil, nil
}

// RequestHitlApproval creates a pending step-up approval request for HIGH_RISK scopes.
func (s *DelegationBrokerService) RequestHitlApproval(
	ctx context.Context,
	tenantID, grantID string,
	highRiskScopes []string,
) (*domain.HitlApprovalSnapshot, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	grant, err := s.grants.FindByID(ctx, tenantID, grantID)
	if err != nil {
		return nil, nil, err
	}
	if grant == nil || grant.Status != domain.GrantStatusActive {
		return nil, domainerrors.NotFound("Active delegation grant not found"), nil
	}

	approvalID, err := uuidv7.New()
	if err != nil {
		return nil, nil, err
	}
	approval := &domain.HitlApprovalSnapshot{
		ID:                approvalID,
		DelegationGrantID: grant.ID,
		HighRiskScopes:    highRiskScopes,
		Status:            "PENDING",
		ExpiresAt:         now.Add(DefaultHitlApprovalTTL),
	}
	if err := s.hitl.Save(ctx, approval); err != nil {
		return nil, nil, err
	}
	return approval, nil, nil
}

// ApproveHitl allows ONLY the owning human subject of the grant to approve a pending HITL request.
func (s *DelegationBrokerService) ApproveHitl(
	ctx context.Context,
	tenantID, approvalID, approvingUserSub string,
) (*domain.HitlApprovalSnapshot, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	approval, err := s.hitl.FindByID(ctx, tenantID, approvalID)
	if err != nil {
		return nil, nil, err
	}
	if approval == nil {
		return nil, domainerrors.NotFound("HITL approval request not found"), nil
	}
	if approval.Status != "PENDING" || !approval.ExpiresAt.After(now) {
		return nil, domainerrors.Conflict("HITL_APPROVAL_NOT_PENDING", "HITL approval is no longer pending or has expired"), nil
	}

	grant, err := s.grants.FindByID(ctx, tenantID, approval.DelegationGrantID)
	if err != nil {
		return nil, nil, err
	}
	if grant == nil || grant.SubjectSub != approvingUserSub {
		return nil, domainerrors.Forbidden("HITL_APPROVER_MISMATCH", "Only the delegating human user may approve this HITL request", nil), nil
	}

	approval.Status = "APPROVED"
	if err := s.hitl.Save(ctx, approval); err != nil {
		return nil, nil, err
	}

	_ = s.audit.Record(ctx, AuditRecord{
		TenantID:     tenantID,
		ActorID:      approvingUserSub,
		ActorRole:    "HUMAN_USER",
		Action:       "HITL_APPROVAL_GRANTED",
		ResourceType: "HitlApproval",
		ResourceID:   approval.ID,
		Diff:         map[string]any{"high_risk_scopes": approval.HighRiskScopes},
	})

	return approval, nil, nil
}

type ExchangeTokenInput struct {
	TenantID         string
	TokenEndpointURL string // Expected aud for client_assertion & htu for DPoP
	GrantType        string
	ClientID         string
	ClientAssertion  string // RFC 7523 private_key_jwt
	DPoPProof        string // Optional (mandatory when agent.RequireDPoP=true) RFC 9449
	// Hop 1 uses DelegationGrantID; Hop 2 sub-delegation passes SubjectToken (parent agent 5-min JWT)
	DelegationGrantID   string
	SubjectToken        string
	SubjectTokenType    string
	RequestedAudience   string
	RequestedScopes     []string
	RequestedTTLSeconds int
	HitlApprovalID      string
}

type ExchangeTokenOutput struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"` // "DPoP" or "Bearer"
	ExpiresIn       int    `json:"expires_in"`
	Scope           string `json:"scope"`
	JTI             string `json:"jti"`
}

// ExchangeDelegationToken executes RFC 8693 OAuth 2.0 Token Exchange with RFC 7523 private_key_jwt,
// optional RFC 9449 DPoP binding, Hop 1 & Hop 2 sub-delegation, HITL atomic single-use consumption,
// live revocation verification, and Ed25519 5-minute JWT issuance.
func (s *DelegationBrokerService) ExchangeDelegationToken(
	ctx context.Context,
	in ExchangeTokenInput,
) (*ExchangeTokenOutput, *domainerrors.DomainError, error) {
	if in.GrantType != GrantTypeTokenExchange {
		return nil, domainerrors.Validation("Unsupported grant_type; expected urn:ietf:params:oauth:grant-type:token-exchange", nil), nil
	}

	now := s.nowFn().UTC()
	policy, err := s.tenants.GetTenantPolicy(ctx, in.TenantID)
	if err != nil {
		return nil, nil, err
	}
	if policy == nil || !policy.Active {
		return nil, domainerrors.Forbidden("TENANT_INACTIVE", "Tenant is not active", nil), nil
	}

	// STEP 1: Authenticate calling AI Agent via RFC 7523 private_key_jwt + JTI replay guard
	agent, err := s.agents.FindAgentByClientID(ctx, in.TenantID, in.ClientID)
	if err != nil {
		return nil, nil, err
	}
	if agent == nil || agent.Status != agentdomain.AgentStatusActive {
		return nil, domainerrors.Unauthorized("AGENT_UNAUTHORIZED", "Agent client is unknown or inactive"), nil
	}

	assertionJTI, assertErr := agentdomain.VerifyClientAssertion(in.ClientAssertion, agent.ClientID, in.TokenEndpointURL, agent.PublicKey, now)
	if assertErr != nil {
		return nil, assertErr, nil
	}
	claimedAssertion, err := s.replayGuard.ClaimOnce(ctx, "client_assertion_jti", in.TenantID+":"+assertionJTI, agentdomain.MaxClientAssertionLifetime+time.Minute)
	if err != nil {
		return nil, nil, err
	}
	if !claimedAssertion {
		return nil, domainerrors.Unauthorized("REPLAY_DETECTED", "client_assertion jti replay detected"), nil
	}

	// STEP 2: Verify RFC 9449 DPoP proof if present or mandatory
	var dpopJKT string
	if strings.TrimSpace(in.DPoPProof) != "" {
		verifiedDPoP, dpopErr := agentdomain.VerifyDPoPProof(in.DPoPProof, "POST", in.TokenEndpointURL, "", now)
		if dpopErr != nil {
			return nil, dpopErr, nil
		}
		claimedDPoP, err := s.replayGuard.ClaimOnce(ctx, "dpop_jti", in.TenantID+":"+verifiedDPoP.JTI, 2*agentdomain.DPoPMaxClockSkew)
		if err != nil {
			return nil, nil, err
		}
		if !claimedDPoP {
			return nil, domainerrors.Unauthorized("REPLAY_DETECTED", "DPoP proof jti replay detected"), nil
		}
		dpopJKT = verifiedDPoP.JKT
	}

	keyRing, err := s.keyRings.GetKeyRing(ctx, in.TenantID)
	if err != nil {
		return nil, nil, err
	}

	// STEP 3: Resolve Hop 1 grant vs Hop 2 parent JWT sub-delegation
	var grant *domain.DelegationGrant
	var subCtx *domain.SubDelegationContext
	var parentScopesOverride []string

	if strings.TrimSpace(in.SubjectToken) != "" {
		if in.SubjectTokenType != TokenTypeAccessToken {
			return nil, domainerrors.Validation("Unsupported subject_token_type", nil), nil
		}
		parentClaims, verifyErr := keyRing.VerifyDelegationToken(in.SubjectToken, in.RequestedAudience, now)
		if verifyErr != nil {
			return nil, verifyErr, nil
		}
		// Check live revocation on parent token BEFORE allowing sub-delegation!
		parentRev, err := s.revocation.CheckRevocation(ctx, RevocationCheckInput{
			TenantID:    in.TenantID,
			JTI:         parentClaims.Jti,
			GrantID:     parentClaims.Dgt,
			SessionID:   parentClaims.Sid,
			SubjectSub:  parentClaims.Sub,
			TokenEpoch:  parentClaims.TEpoch,
			ActiveEpoch: policy.RevocationEpoch,
		})
		if err != nil {
			return nil, nil, err
		}
		if parentRev.Revoked {
			return nil, domainerrors.Unauthorized("PARENT_TOKEN_REVOKED", "Parent delegation token has been revoked"), nil
		}

		grant, err = s.grants.FindByID(ctx, in.TenantID, parentClaims.Dgt)
		if err != nil {
			return nil, nil, err
		}
		if grant == nil {
			return nil, domainerrors.Forbidden("GRANT_NOT_FOUND", "Parent delegation grant not found", nil), nil
		}
		parentScopesOverride = strings.Fields(parentClaims.Scope)
		subCtx = &domain.SubDelegationContext{
			ChildAgentClientID:   agent.ClientID,
			ParentTokenExpiresAt: time.Unix(parentClaims.Exp, 0).UTC(),
			ParentActorChain:     parentClaims.Act,
		}
	} else {
		grant, err = s.grants.FindByID(ctx, in.TenantID, in.DelegationGrantID)
		if err != nil {
			return nil, nil, err
		}
		if grant == nil {
			return nil, domainerrors.NotFound("Delegation grant not found"), nil
		}
		if grant.AgentID != agent.ID {
			return nil, domainerrors.Forbidden("GRANT_AGENT_MISMATCH", "Delegation grant does not belong to authenticated agent", nil), nil
		}
	}

	// STEP 4: Live revocation check on grant/session/user/tenant epoch
	revStatus, err := s.revocation.CheckRevocation(ctx, RevocationCheckInput{
		TenantID:    in.TenantID,
		GrantID:     grant.ID,
		SessionID:   grant.UserSessionID,
		SubjectSub:  grant.SubjectSub,
		TokenEpoch:  policy.RevocationEpoch,
		ActiveEpoch: policy.RevocationEpoch,
	})
	if err != nil {
		return nil, nil, err
	}
	if revStatus.Revoked {
		return nil, domainerrors.Unauthorized("DELEGATION_REVOKED", "Delegation authority has been revoked: "+revStatus.Reason), nil
	}

	sess, err := s.sessions.GetSessionSnapshot(ctx, in.TenantID, grant.UserSessionID, now)
	if err != nil {
		return nil, nil, err
	}

	var hitlSnap *domain.HitlApprovalSnapshot
	if strings.TrimSpace(in.HitlApprovalID) != "" {
		hitlSnap, err = s.hitl.FindByID(ctx, in.TenantID, in.HitlApprovalID)
		if err != nil {
			return nil, nil, err
		}
	}

	// For Hop 2 sub-delegation, intersect against parent token's scopes so child NEVER exceeds parent!
	effectiveSessionScopes := []string{}
	sessionActive := false
	if sess != nil {
		sessionActive = sess.Active
		effectiveSessionScopes = sess.GrantedScopes
	}
	if len(parentScopesOverride) > 0 {
		effectiveSessionScopes = intersectStringSlices(effectiveSessionScopes, parentScopesOverride)
	}

	// STEP 5: Domain Invariant Evaluation
	ttl := in.RequestedTTLSeconds
	if ttl == 0 {
		ttl = domain.MaxTokenTTLSeconds
	}
	spec, domErr := grant.EvaluateTokenMint(domain.MintTokenRequestInput{
		Now:                  now,
		RequestedTTLSeconds:  ttl,
		RequestedAudience:    in.RequestedAudience,
		RequestedScopes:      in.RequestedScopes,
		UserSessionActive:    sessionActive,
		UserSessionScopes:    effectiveSessionScopes,
		AgentMaxScopes:       agent.MaxAllowedScopes,
		AgentRequireDPoP:     agent.RequireDPoP,
		TenantAllowedScopes:  policy.AllowedScopes,
		TenantHighRiskScopes: policy.HighRiskScopes,
		DPoPJKT:              dpopJKT,
		HitlApproval:         hitlSnap,
		SubDelegation:        subCtx,
	})
	if domErr != nil {
		_ = s.audit.Record(ctx, AuditRecord{
			TenantID:     in.TenantID,
			ActorID:      "agent:" + agent.ClientID,
			ActorRole:    "AI_AGENT",
			Action:       "TOKEN_EXCHANGE_DENIED",
			ResourceType: "DelegationGrant",
			ResourceID:   grant.ID,
			Diff:         map[string]any{"error_code": domErr.Code, "requested_scopes": in.RequestedScopes},
		})
		return nil, domErr, nil
	}

	// STEP 6: Atomic single-use HITL consumption (prevents TOCTOU race condition!)
	if spec.ConsumedHitlApprovalID != "" {
		consumed, err := s.hitl.MarkConsumedOnce(ctx, in.TenantID, spec.ConsumedHitlApprovalID, now)
		if err != nil {
			return nil, nil, err
		}
		if !consumed {
			return nil, domainerrors.Forbidden("HITL_APPROVAL_INVALID", "HITL approval was already consumed concurrently", nil), nil
		}
	}

	// STEP 7: Mint Ed25519 5-minute at+jwt
	signed, signErr := keyRing.SignDelegationToken(domain.SignDelegationJWTInput{
		SubjectSub:            spec.SubjectSub,
		Audience:              spec.Audience,
		TenantID:              spec.TenantID,
		UserSessionID:         spec.UserSessionID,
		DelegationGrantID:     spec.GrantID,
		TenantRevocationEpoch: policy.RevocationEpoch,
		Scopes:                spec.Scopes,
		ActorChain:            spec.ActorChain,
		IssuedAt:              spec.IssuedAt,
		ExpiresAt:             spec.ExpiresAt,
		DPoPJKT:               spec.DPoPJKT,
	})
	if signErr != nil {
		return nil, signErr, nil
	}

	if err := s.issuedTokens.RecordIssuedToken(ctx, IssuedTokenRecord{
		JTI:               signed.JTI,
		TenantID:          spec.TenantID,
		DelegationGrantID: spec.GrantID,
		UserSessionID:     spec.UserSessionID,
		SubjectSub:        spec.SubjectSub,
		ActorChain:        spec.ActorChain,
		TargetAudience:    spec.Audience,
		Scopes:            spec.Scopes,
		DPoPJKT:           spec.DPoPJKT,
		Kid:               signed.Kid,
		TenantEpoch:       policy.RevocationEpoch,
		IssuedAt:          spec.IssuedAt,
		ExpiresAt:         spec.ExpiresAt,
	}); err != nil {
		return nil, nil, fmt.Errorf("record issued token: %w", err)
	}

	tokenType := "Bearer"
	if spec.DPoPJKT != "" {
		tokenType = "DPoP"
	}

	_ = s.audit.Record(ctx, AuditRecord{
		TenantID:     in.TenantID,
		ActorID:      spec.ActorChain.Sub,
		ActorRole:    "AI_AGENT",
		Action:       "DELEGATION_TOKEN_MINTED",
		ResourceType: "IssuedToken",
		ResourceID:   signed.JTI,
		Diff: map[string]any{
			"subject_sub": spec.SubjectSub,
			"audience":    spec.Audience,
			"scopes":      spec.Scopes,
			"ttl_seconds": spec.EffectiveTTLSeconds,
			"dpop_bound":  spec.DPoPJKT != "",
			"chain_depth": spec.ActorChain.DelegationDepth,
		},
	})

	return &ExchangeTokenOutput{
		AccessToken:     signed.Token,
		IssuedTokenType: TokenTypeAccessToken,
		TokenType:       tokenType,
		ExpiresIn:       spec.EffectiveTTLSeconds,
		Scope:           strings.Join(spec.Scopes, " "),
		JTI:             signed.JTI,
	}, nil, nil
}

func intersectStringSlices(a, b []string) []string {
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	out := make([]string, 0, len(a))
	for _, s := range a {
		norm := strings.ToLower(strings.TrimSpace(s))
		if _, ok := setB[norm]; ok {
			out = append(out, norm)
		}
	}
	return out
}

