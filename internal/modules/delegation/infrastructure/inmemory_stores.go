package infrastructure

import (
	"context"
	"sync"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

// InMemoryDelegationStore provides thread-safe in-memory implementations of Phase 3 ports
// for fast race-tested unit/integration tests and zero-dependency local demos.
type InMemoryDelegationStore struct {
	mu           sync.RWMutex
	tenants      map[string]*application.TenantPolicySnapshot
	agentsByCID  map[string]*agentdomain.AgentIdentity
	agentsByID   map[string]*agentdomain.AgentIdentity
	grants       map[string]*domain.DelegationGrant
	hitl         map[string]*domain.HitlApprovalSnapshot
	issuedTokens map[string]application.IssuedTokenRecord
	keyRings     map[string]*domain.TenantSigningKeyRing
	audits       []application.AuditRecord
}

func NewInMemoryDelegationStore() *InMemoryDelegationStore {
	return &InMemoryDelegationStore{
		tenants:      make(map[string]*application.TenantPolicySnapshot),
		agentsByCID:  make(map[string]*agentdomain.AgentIdentity),
		agentsByID:   make(map[string]*agentdomain.AgentIdentity),
		grants:       make(map[string]*domain.DelegationGrant),
		hitl:         make(map[string]*domain.HitlApprovalSnapshot),
		issuedTokens: make(map[string]application.IssuedTokenRecord),
		keyRings:     make(map[string]*domain.TenantSigningKeyRing),
	}
}

func (s *InMemoryDelegationStore) PutTenant(p application.TenantPolicySnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := p
	s.tenants[p.TenantID] = &clone
}

func (s *InMemoryDelegationStore) IncrementTenantEpoch(tenantID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tenants[tenantID]; ok {
		t.RevocationEpoch++
		return t.RevocationEpoch
	}
	return 0
}

func (s *InMemoryDelegationStore) GetTenantPolicy(_ context.Context, tenantID string) (*application.TenantPolicySnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tenants[tenantID]
	if !ok {
		return nil, nil
	}
	clone := *t
	return &clone, nil
}

func (s *InMemoryDelegationStore) RegisterAgent(a agentdomain.AgentIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := a
	s.agentsByCID[a.TenantID+":"+a.ClientID] = &clone
	s.agentsByID[a.TenantID+":"+a.ID] = &clone
}

func (s *InMemoryDelegationStore) FindAgentByClientID(_ context.Context, tenantID, clientID string) (*agentdomain.AgentIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.agentsByCID[tenantID+":"+clientID]
	if !ok {
		return nil, nil
	}
	clone := *a
	return &clone, nil
}

func (s *InMemoryDelegationStore) FindAgentByID(_ context.Context, tenantID, agentID string) (*agentdomain.AgentIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.agentsByID[tenantID+":"+agentID]
	if !ok {
		return nil, nil
	}
	clone := *a
	return &clone, nil
}

func (s *InMemoryDelegationStore) PutKeyRing(tenantID string, ring *domain.TenantSigningKeyRing) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyRings[tenantID] = ring
}

func (s *InMemoryDelegationStore) GetKeyRing(_ context.Context, tenantID string) (*domain.TenantSigningKeyRing, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyRings[tenantID], nil
}

func (s *InMemoryDelegationStore) Save(_ context.Context, grant *domain.DelegationGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := *grant
	s.grants[grant.TenantID+":"+grant.ID] = &clone
	return nil
}

func (s *InMemoryDelegationStore) FindByID(_ context.Context, tenantID, grantID string) (*domain.DelegationGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.grants[tenantID+":"+grantID]
	if !ok {
		return nil, nil
	}
	clone := *g
	return &clone, nil
}

func (s *InMemoryDelegationStore) SaveHitl(_ context.Context, approval *domain.HitlApprovalSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := *approval
	s.hitl[approval.ID] = &clone
	return nil
}

type InMemoryHitlRepo struct {
	mu      sync.Mutex
	records map[string]*domain.HitlApprovalSnapshot
}

func NewInMemoryHitlRepo() *InMemoryHitlRepo {
	return &InMemoryHitlRepo{records: make(map[string]*domain.HitlApprovalSnapshot)}
}

func (r *InMemoryHitlRepo) Save(_ context.Context, approval *domain.HitlApprovalSnapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *approval
	r.records[approval.ID] = &clone
	return nil
}

func (r *InMemoryHitlRepo) FindByID(_ context.Context, _, approvalID string) (*domain.HitlApprovalSnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.records[approvalID]
	if !ok {
		return nil, nil
	}
	clone := *a
	return &clone, nil
}

func (r *InMemoryHitlRepo) MarkConsumedOnce(_ context.Context, _, approvalID string, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.records[approvalID]
	if !ok || a.Status != "APPROVED" || a.ConsumedAt != nil || !a.ExpiresAt.After(now) {
		return false, nil
	}
	ts := now.UTC()
	a.Status = "CONSUMED"
	a.ConsumedAt = &ts
	return true, nil
}

func (s *InMemoryDelegationStore) RecordIssuedToken(_ context.Context, rec application.IssuedTokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuedTokens[rec.TenantID+":"+rec.JTI] = rec
	return nil
}

func (s *InMemoryDelegationStore) FindByJTI(_ context.Context, tenantID, jti string) (*application.IssuedTokenRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.issuedTokens[tenantID+":"+jti]
	if !ok {
		return nil, nil
	}
	return &rec, nil
}

func (s *InMemoryDelegationStore) Record(_ context.Context, rec application.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audits = append(s.audits, rec)
	return nil
}

func (s *InMemoryDelegationStore) Audits() []application.AuditRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]application.AuditRecord, len(s.audits))
	copy(out, s.audits)
	return out
}

