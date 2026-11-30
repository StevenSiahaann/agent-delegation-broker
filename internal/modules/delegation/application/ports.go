package application

import (
	"context"
	"crypto/ed25519"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

type TenantPolicySnapshot struct {
	TenantID        string
	Slug            string
	RevocationEpoch int
	AllowedScopes   []string
	HighRiskScopes  []string
	Active          bool
}

type SessionSnapshot struct {
	SessionID     string
	TenantID      string
	ExternalSub   string
	GrantedScopes []string
	Active        bool
	ExpiresAt     time.Time
}

type IssuedTokenRecord struct {
	JTI               string
	TenantID          string
	DelegationGrantID string
	UserSessionID     string
	SubjectSub        string
	ActorChain        domain.ActorClaimNode
	TargetAudience    string
	Scopes            []string
	DPoPJKT           string
	Kid               string
	TenantEpoch       int
	IssuedAt          time.Time
	ExpiresAt         time.Time
}

type AuditRecord struct {
	TenantID     string
	ActorID      string
	ActorRole    string
	Action       string
	ResourceType string
	ResourceID   string
	Diff         map[string]any
}

type RevocationCheckInput struct {
	TenantID    string
	JTI         string
	GrantID     string
	SessionID   string
	SubjectSub  string
	TokenEpoch  int
	ActiveEpoch int
}

type RevocationStatus struct {
	Revoked bool
	Reason  string
}

type TenantPolicyProviderPort interface {
	GetTenantPolicy(ctx context.Context, tenantID string) (*TenantPolicySnapshot, error)
}

type SessionLookupPort interface {
	GetSessionSnapshot(ctx context.Context, tenantID, sessionID string, now time.Time) (*SessionSnapshot, error)
}

type AgentLookupPort interface {
	FindAgentByClientID(ctx context.Context, tenantID, clientID string) (*agentdomain.AgentIdentity, error)
	FindAgentByID(ctx context.Context, tenantID, agentID string) (*agentdomain.AgentIdentity, error)
}

type DelegationGrantRepositoryPort interface {
	Save(ctx context.Context, grant *domain.DelegationGrant) error
	FindByID(ctx context.Context, tenantID, grantID string) (*domain.DelegationGrant, error)
}

type HitlApprovalRepositoryPort interface {
	Save(ctx context.Context, approval *domain.HitlApprovalSnapshot) error
	FindByID(ctx context.Context, tenantID, approvalID string) (*domain.HitlApprovalSnapshot, error)
	// MarkConsumedOnce performs an atomic Compare-And-Swap from APPROVED -> CONSUMED (prevents concurrent double-spend).
	MarkConsumedOnce(ctx context.Context, tenantID, approvalID string, now time.Time) (bool, error)
}

type IssuedTokenStorePort interface {
	RecordIssuedToken(ctx context.Context, rec IssuedTokenRecord) error
	FindByJTI(ctx context.Context, tenantID, jti string) (*IssuedTokenRecord, error)
}

type SigningKeyRingProviderPort interface {
	GetKeyRing(ctx context.Context, tenantID string) (*domain.TenantSigningKeyRing, error)
}

type RevocationCheckPort interface {
	CheckRevocation(ctx context.Context, in RevocationCheckInput) (RevocationStatus, error)
}

type ReplayGuardPort interface {
	ClaimOnce(ctx context.Context, namespace, key string, ttl time.Duration) (bool, error)
}

type AuditRecorderPort interface {
	Record(ctx context.Context, rec AuditRecord) error
}

// Helper for extracting public key type cleanly when needed by tests.
type AgentPublicKey = ed25519.PublicKey

