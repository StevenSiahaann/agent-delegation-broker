package application

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	delegationapp "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/revocation/domain"
	revinfra "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/infrastructure"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/telemetry"
)

// RevocationStorePort abstracts Redis fast cache and PostgreSQL authoritative store.
type RevocationStorePort interface {
	SetTenantEpoch(ctx context.Context, tenantID string, epoch int) error
	IncrementTenantEpoch(ctx context.Context, tenantID string) (int, error)
	MarkRevoked(ctx context.Context, tenantID string, targetType domain.RevocationTargetType, targetID string, ttl time.Duration) error
	Lookup(ctx context.Context, req revinfra.RevocationLookupRequest) (revinfra.RevocationLookupState, error)
}

type ResourceServerLookupPort interface {
	FindByClientID(ctx context.Context, tenantID, clientID string) (*agentdomain.ResourceServer, error)
}

type InboxStorePort interface {
	ClaimEvent(ctx context.Context, tenantID, producer, eventID string) (bool, error)
}

type OutboxStorePort interface {
	Enqueue(ctx context.Context, tenantID string, event domain.CloudEvent) error
	Pending() []*revinfra.OutboxRecord
	MarkPublished(id string)
	RecordFailureOrQuarantine(id string, maxRetries int, errMsg string)
}

// RevocationService implements ADR-0002: 3-Layer Fail-Closed Hybrid Revocation Engine.
type RevocationService struct {
	fastCache      RevocationStorePort
	authoritative  RevocationStorePort
	resourceSrvs   ResourceServerLookupPort
	keyRings       delegationapp.SigningKeyRingProviderPort
	replayGuard    delegationapp.ReplayGuardPort
	inbox          InboxStorePort
	outbox         OutboxStorePort
	audit          delegationapp.AuditRecorderPort
	nowFn          func() time.Time
}

func NewRevocationService(
	fastCache RevocationStorePort,
	authoritative RevocationStorePort,
	resourceSrvs ResourceServerLookupPort,
	keyRings delegationapp.SigningKeyRingProviderPort,
	replayGuard delegationapp.ReplayGuardPort,
	inbox InboxStorePort,
	outbox OutboxStorePort,
	audit delegationapp.AuditRecorderPort,
	nowFn func() time.Time,
) *RevocationService {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &RevocationService{
		fastCache:     fastCache,
		authoritative: authoritative,
		resourceSrvs:  resourceSrvs,
		keyRings:      keyRings,
		replayGuard:   replayGuard,
		inbox:         inbox,
		outbox:        outbox,
		audit:         audit,
		nowFn:         nowFn,
	}
}

// CheckRevocation satisfies delegation/application.RevocationCheckPort with strict Fail-Closed semantics:
//  1. Query Fast Cache (Redis 7).
//  2. On cache failure/timeout -> fall back automatically to Authoritative Store (PostgreSQL 18).
//  3. If BOTH fail -> return error (HTTP 503), NEVER fail-open!
func (s *RevocationService) CheckRevocation(ctx context.Context, in delegationapp.RevocationCheckInput) (delegationapp.RevocationStatus, error) {
	req := revinfra.RevocationLookupRequest{
		TenantID:   in.TenantID,
		JTI:        in.JTI,
		GrantID:    in.GrantID,
		SessionID:  in.SessionID,
		SubjectSub: in.SubjectSub,
	}

	state, err := s.fastCache.Lookup(ctx, req)
	if err != nil {
		// FAIL-CLOSED FALLBACK: Redis outage falls back to PostgreSQL authoritative store
		state, err = s.authoritative.Lookup(ctx, req)
		if err != nil {
			return delegationapp.RevocationStatus{}, fmt.Errorf("fail-closed revocation lookup unavailable: %w", err)
		}
	}

	activeEpoch := state.ActiveTenantEpoch
	if in.ActiveEpoch > activeEpoch {
		activeEpoch = in.ActiveEpoch
	}

	decision := domain.EvaluateRevocation(domain.RevocationEvalInput{
		TokenEpoch:        in.TokenEpoch,
		ActiveTenantEpoch: activeEpoch,
		UserRevoked:       state.UserRevoked,
		SessionRevoked:    state.SessionRevoked,
		GrantRevoked:      state.GrantRevoked,
		JTIRevoked:        state.JTIRevoked,
	})
	return delegationapp.RevocationStatus{
		Revoked: decision.Revoked,
		Reason:  decision.Reason,
	}, nil
}

// ==============================================================================
// Authenticated RFC 7662 Token Introspection (Audience-Bound Anti-Oracle)
// ==============================================================================

type IntrospectInput struct {
	TenantID              string
	IntrospectEndpointURL string
	ResourceServerClient  string
	ClientAssertion       string // RFC 7523 private_key_jwt of calling Resource Server
	Token                 string
}

type IntrospectOutput struct {
	Active           bool                              `json:"active"`
	Sub              string                            `json:"sub,omitempty"`
	Aud              string                            `json:"aud,omitempty"`
	Scope            string                            `json:"scope,omitempty"`
	Exp              int64                             `json:"exp,omitempty"`
	Iat              int64                             `json:"iat,omitempty"`
	JTI              string                            `json:"jti,omitempty"`
	Act              *delegationdomain.ActorClaimNode  `json:"act,omitempty"`
	Cnf              *delegationdomain.ConfirmationClaim `json:"cnf,omitempty"`
	RevocationReason string                            `json:"revocation_reason,omitempty"`
}

func (s *RevocationService) IntrospectToken(ctx context.Context, in IntrospectInput) (*IntrospectOutput, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()

	// STEP 1: Authenticate calling Resource Server (RFC 7662 §2.1)
	rs, err := s.resourceSrvs.FindByClientID(ctx, in.TenantID, in.ResourceServerClient)
	if err != nil {
		return nil, nil, err
	}
	if rs == nil || rs.Status != "ACTIVE" {
		return nil, domainerrors.Unauthorized("RESOURCE_SERVER_UNAUTHORIZED", "Resource server is unknown or disabled"), nil
	}

	assertionJTI, assertErr := agentdomain.VerifyClientAssertion(in.ClientAssertion, rs.ClientID, in.IntrospectEndpointURL, rs.PublicKey, now)
	if assertErr != nil {
		return nil, assertErr, nil
	}
	claimed, err := s.replayGuard.ClaimOnce(ctx, "rs_assertion_jti", in.TenantID+":"+assertionJTI, agentdomain.MaxClientAssertionLifetime+time.Minute)
	if err != nil {
		return nil, nil, err
	}
	if !claimed {
		return nil, domainerrors.Unauthorized("REPLAY_DETECTED", "Resource server client_assertion replay detected"), nil
	}

	// STEP 2: Cryptographically verify token bound strictly to THIS Resource Server's AudienceURI (anti-oracle!)
	keyRing, err := s.keyRings.GetKeyRing(ctx, in.TenantID)
	if err != nil {
		return nil, nil, err
	}
	claims, verifyErr := keyRing.VerifyDelegationToken(in.Token, rs.AudienceURI, now)
	if verifyErr != nil {
		return &IntrospectOutput{Active: false}, nil, nil
	}

	// STEP 3: Live Fail-Closed Revocation Check
	status, err := s.CheckRevocation(ctx, delegationapp.RevocationCheckInput{
		TenantID:   in.TenantID,
		JTI:        claims.Jti,
		GrantID:    claims.Dgt,
		SessionID:  claims.Sid,
		SubjectSub: claims.Sub,
		TokenEpoch: claims.TEpoch,
	})
	if err != nil {
		return nil, nil, err
	}
	if status.Revoked {
		return &IntrospectOutput{
			Active:           false,
			RevocationReason: status.Reason,
		}, nil, nil
	}

	actCopy := claims.Act
	return &IntrospectOutput{
		Active: true,
		Sub:    claims.Sub,
		Aud:    claims.Aud,
		Scope:  claims.Scope,
		Exp:    claims.Exp,
		Iat:    claims.Iat,
		JTI:    claims.Jti,
		Act:    &actCopy,
		Cnf:    claims.Cnf,
	}, nil, nil
}

// ==============================================================================
// Revocation Commands (Durable PG + Fast Redis + Outbox CloudEvent + Audit)
// ==============================================================================

func (s *RevocationService) RevokeTarget(
	ctx context.Context,
	tenantID string,
	targetType domain.RevocationTargetType,
	targetID, actorID, reason string,
	ttl time.Duration,
) error {
	if ttl < domain.MinRevocationCacheTTL {
		ttl = domain.MinRevocationCacheTTL
	}
	// Write durably to Authoritative Store FIRST (Source of Truth)
	if err := s.authoritative.MarkRevoked(ctx, tenantID, targetType, targetID, ttl); err != nil {
		return fmt.Errorf("persist authoritative revocation: %w", err)
	}
	// Best-effort immediate update to Fast Cache (if Redis is down, Fail-Closed fallback reads PG!)
	_ = s.fastCache.MarkRevoked(ctx, tenantID, targetType, targetID, ttl)

	now := s.nowFn().UTC()
	tc := telemetry.FromContext(ctx)
	tp := telemetry.FormatTraceparent(tc.TraceID, tc.SpanID)
	event := domain.NewRevocationCloudEvent("com.broker.revocation.triggered.v1", tp, now, map[string]any{
		"tenant_id":   tenantID,
		"target_type": string(targetType),
		"target_id":   targetID,
		"reason":      reason,
	})
	if err := s.outbox.Enqueue(ctx, tenantID, event); err != nil {
		return fmt.Errorf("enqueue revocation outbox event: %w", err)
	}

	_ = s.audit.Record(ctx, delegationapp.AuditRecord{
		TenantID:     tenantID,
		ActorID:      actorID,
		ActorRole:    "SECURITY_CONTROL",
		Action:       "REVOCATION_TRIGGERED",
		ResourceType: string(targetType),
		ResourceID:   targetID,
		Diff:         map[string]any{"reason": reason},
	})
	return nil
}

// TriggerTenantEmergencyKillSwitch atomically increments tenant_revocation_epoch,
// invalidating EVERY active agent JWT across the entire tenant in < 500ms.
func (s *RevocationService) TriggerTenantEmergencyKillSwitch(ctx context.Context, tenantID, actorID, reason string) (int, error) {
	newEpoch, err := s.authoritative.IncrementTenantEpoch(ctx, tenantID)
	if err != nil {
		return 0, fmt.Errorf("increment authoritative tenant epoch: %w", err)
	}
	_ = s.fastCache.SetTenantEpoch(ctx, tenantID, newEpoch)

	now := s.nowFn().UTC()
	tc := telemetry.FromContext(ctx)
	tp := telemetry.FormatTraceparent(tc.TraceID, tc.SpanID)
	event := domain.NewRevocationCloudEvent("com.broker.tenant.kill_switch.v1", tp, now, map[string]any{
		"tenant_id": tenantID,
		"new_epoch": newEpoch,
		"reason":    reason,
	})
	if err := s.outbox.Enqueue(ctx, tenantID, event); err != nil {
		return 0, err
	}

	_ = s.audit.Record(ctx, delegationapp.AuditRecord{
		TenantID:     tenantID,
		ActorID:      actorID,
		ActorRole:    "TENANT_ADMIN",
		Action:       "TENANT_EMERGENCY_KILL_SWITCH",
		ResourceType: "Tenant",
		ResourceID:   tenantID,
		Diff:         map[string]any{"new_epoch": newEpoch, "reason": reason},
	})
	return newEpoch, nil
}

type InboundRevocationResult struct {
	Processed           bool
	IdempotentDuplicate bool
	TargetType          domain.RevocationTargetType
	TargetID            string
}

// HandleOidcBackChannelLogout verifies OIDC BCL 1.0 logout_token, deduplicates via Inbox, and triggers revocation.
func (s *RevocationService) HandleOidcBackChannelLogout(
	ctx context.Context,
	tenantID, expectedIssuer, expectedClientID, rawLogoutToken string,
	idpJWKS map[string]ed25519.PublicKey,
) (*InboundRevocationResult, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	verified, domErr := domain.VerifyBackChannelLogoutToken(rawLogoutToken, expectedIssuer, expectedClientID, idpJWKS, now)
	if domErr != nil {
		return nil, domErr, nil
	}

	claimed, err := s.inbox.ClaimEvent(ctx, tenantID, "oidc_bcl:"+expectedIssuer, verified.JTI)
	if err != nil {
		return nil, nil, err
	}
	if !claimed {
		return &InboundRevocationResult{Processed: false, IdempotentDuplicate: true}, nil, nil
	}

	targetType := domain.TargetTypeSession
	targetID := verified.Sid
	if targetID == "" {
		targetType = domain.TargetTypeUser
		targetID = verified.Sub
	}
	if err := s.RevokeTarget(ctx, tenantID, targetType, targetID, "idp:"+expectedIssuer, "OIDC_BACKCHANNEL_LOGOUT", 24*time.Hour); err != nil {
		return nil, nil, err
	}
	return &InboundRevocationResult{Processed: true, TargetType: targetType, TargetID: targetID}, nil, nil
}

// HandleSsfCaepEvent verifies OpenID SSF 1.0 / CAEP 1.0 Security Event Token (RFC 8417), deduplicates via Inbox, and revokes.
func (s *RevocationService) HandleSsfCaepEvent(
	ctx context.Context,
	tenantID, expectedIssuer, expectedAudience, rawSET string,
	transmitterJWKS map[string]ed25519.PublicKey,
) (*InboundRevocationResult, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	verified, domErr := domain.VerifySecurityEventToken(rawSET, expectedIssuer, expectedAudience, transmitterJWKS, now)
	if domErr != nil {
		return nil, domErr, nil
	}

	claimed, err := s.inbox.ClaimEvent(ctx, tenantID, "ssf_caep:"+expectedIssuer, verified.JTI)
	if err != nil {
		return nil, nil, err
	}
	if !claimed {
		return &InboundRevocationResult{Processed: false, IdempotentDuplicate: true}, nil, nil
	}

	targetType := domain.TargetTypeUser
	targetID := verified.SubjectSub
	if verified.EventType == domain.EventTypeCaepSessionRevoke && verified.SessionID != "" {
		targetType = domain.TargetTypeSession
		targetID = verified.SessionID
	}
	if err := s.RevokeTarget(ctx, tenantID, targetType, targetID, "ssf:"+expectedIssuer, "SSF_CAEP_"+verified.EventType, 24*time.Hour); err != nil {
		return nil, nil, err
	}
	return &InboundRevocationResult{Processed: true, TargetType: targetType, TargetID: targetID}, nil, nil
}

// HandleSignedScimWebhook verifies Rule 16 HMAC-SHA256 + 5-min replay window, deduplicates via Inbox, and revokes offboarded user.
func (s *RevocationService) HandleSignedScimWebhook(
	ctx context.Context,
	tenantID, producer, webhookSecret string,
	timestampUnix int64,
	signatureHex string,
	rawBody []byte,
) (*InboundRevocationResult, *domainerrors.DomainError, error) {
	now := s.nowFn().UTC()
	if sigErr := domain.VerifySignedWebhook(webhookSecret, timestampUnix, signatureHex, rawBody, now); sigErr != nil {
		return nil, sigErr, nil
	}

	var payload struct {
		EventID    string `json:"event_id"`
		EventType  string `json:"event_type"`
		SubjectSub string `json:"subject_sub"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil || strings.TrimSpace(payload.EventID) == "" || strings.TrimSpace(payload.SubjectSub) == "" {
		return nil, domainerrors.Validation("Malformed SCIM offboarding webhook payload", nil), nil
	}

	claimed, err := s.inbox.ClaimEvent(ctx, tenantID, "webhook:"+producer, payload.EventID)
	if err != nil {
		return nil, nil, err
	}
	if !claimed {
		return &InboundRevocationResult{Processed: false, IdempotentDuplicate: true}, nil, nil
	}

	if err := s.RevokeTarget(ctx, tenantID, domain.TargetTypeUser, payload.SubjectSub, "webhook:"+producer, "SCIM_USER_DEPROVISIONED", 24*time.Hour); err != nil {
		return nil, nil, err
	}
	return &InboundRevocationResult{Processed: true, TargetType: domain.TargetTypeUser, TargetID: payload.SubjectSub}, nil, nil
}

// ProcessOutboxBatch delivers pending CloudEvents 1.0 to downstream subscribers and quarantines poison-pills into DLQ.
func (s *RevocationService) ProcessOutboxBatch(ctx context.Context, maxRetries int, publishFn func(ctx context.Context, ev domain.CloudEvent) error) (publishedCount int, failedCount int) {
	if maxRetries <= 0 {
		maxRetries = 3
	}
	for _, rec := range s.outbox.Pending() {
		if err := publishFn(ctx, rec.Event); err != nil {
			s.outbox.RecordFailureOrQuarantine(rec.ID, maxRetries, err.Error())
			failedCount++
			continue
		}
		s.outbox.MarkPublished(rec.ID)
		publishedCount++
	}
	return publishedCount, failedCount
}

