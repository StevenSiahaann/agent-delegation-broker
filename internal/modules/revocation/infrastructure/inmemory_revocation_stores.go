package infrastructure

import (
	"context"
	"errors"
	"sync"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/revocation/domain"
)

var (
	ErrFastCacheUnavailable          = errors.New("redis revocation cache unavailable")
	ErrAuthoritativeStoreUnavailable = errors.New("postgresql authoritative store unavailable")
)

type RevocationLookupRequest struct {
	TenantID   string
	JTI        string
	GrantID    string
	SessionID  string
	SubjectSub string
}

type RevocationLookupState struct {
	ActiveTenantEpoch int
	UserRevoked       bool
	SessionRevoked    bool
	GrantRevoked      bool
	JTIRevoked        bool
}

// InMemoryRevocationBackend simulates either the Fast Cache (Redis 7) or Authoritative Store (PostgreSQL 18),
// with injectable simulated outages for deterministic Fail-Closed Chaos Testing (Rule 06 §6).
type InMemoryRevocationBackend struct {
	mu          sync.RWMutex
	outage      bool
	errOnOutage error
	epochs      map[string]int
	revoked     map[string]time.Time
	nowFn       func() time.Time
}

func NewInMemoryRevocationBackend(outageErr error, nowFn func() time.Time) *InMemoryRevocationBackend {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &InMemoryRevocationBackend{
		errOnOutage: outageErr,
		epochs:      make(map[string]int),
		revoked:     make(map[string]time.Time),
		nowFn:       nowFn,
	}
}

func (b *InMemoryRevocationBackend) SetSimulatedOutage(down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.outage = down
}

func (b *InMemoryRevocationBackend) SetTenantEpoch(_ context.Context, tenantID string, epoch int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.outage {
		return b.errOnOutage
	}
	b.epochs[tenantID] = epoch
	return nil
}

func (b *InMemoryRevocationBackend) IncrementTenantEpoch(_ context.Context, tenantID string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.outage {
		return 0, b.errOnOutage
	}
	cur := b.epochs[tenantID]
	if cur == 0 {
		cur = 1
	}
	cur++
	b.epochs[tenantID] = cur
	return cur, nil
}

func (b *InMemoryRevocationBackend) MarkRevoked(_ context.Context, tenantID string, targetType domain.RevocationTargetType, targetID string, ttl time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.outage {
		return b.errOnOutage
	}
	if ttl < domain.MinRevocationCacheTTL {
		ttl = domain.MinRevocationCacheTTL
	}
	key := tenantID + ":" + string(targetType) + ":" + targetID
	b.revoked[key] = b.nowFn().UTC().Add(ttl)
	return nil
}

func (b *InMemoryRevocationBackend) Lookup(_ context.Context, req RevocationLookupRequest) (RevocationLookupState, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.outage {
		return RevocationLookupState{}, b.errOnOutage
	}

	now := b.nowFn().UTC()
	isRev := func(tt domain.RevocationTargetType, id string) bool {
		if id == "" {
			return false
		}
		exp, ok := b.revoked[req.TenantID+":"+string(tt)+":"+id]
		return ok && now.Before(exp)
	}

	epoch := b.epochs[req.TenantID]
	if epoch == 0 {
		epoch = 1
	}

	return RevocationLookupState{
		ActiveTenantEpoch: epoch,
		UserRevoked:       isRev(domain.TargetTypeUser, req.SubjectSub),
		SessionRevoked:    isRev(domain.TargetTypeSession, req.SessionID),
		GrantRevoked:      isRev(domain.TargetTypeGrant, req.GrantID),
		JTIRevoked:        isRev(domain.TargetTypeJTI, req.JTI),
	}, nil
}

// InMemoryInboxStore provides Rule 16 Transactional Inbox deduplication (`ON CONFLICT DO NOTHING` semantics).
type InMemoryInboxStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func NewInMemoryInboxStore() *InMemoryInboxStore {
	return &InMemoryInboxStore{seen: make(map[string]struct{})}
}

func (s *InMemoryInboxStore) ClaimEvent(_ context.Context, tenantID, producer, eventID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tenantID + ":" + producer + ":" + eventID
	if _, exists := s.seen[k]; exists {
		return false, nil
	}
	s.seen[k] = struct{}{}
	return true, nil
}

// OutboxRecord & DeadLetterRecord implement Rule 10/16 Transactional Outbox + DLQ Quarantine.
type OutboxRecord struct {
	ID         string
	TenantID   string
	Event      domain.CloudEvent
	Status     string // PENDING, PUBLISHED, FAILED
	RetryCount int
}

type DeadLetterRecord struct {
	OriginalEventID string
	TenantID        string
	EventType       string
	Event           domain.CloudEvent
	ErrorMessage    string
	RetryCount      int
}

type InMemoryOutboxStore struct {
	mu      sync.Mutex
	records []*OutboxRecord
	dlq     []DeadLetterRecord
}

func NewInMemoryOutboxStore() *InMemoryOutboxStore {
	return &InMemoryOutboxStore{}
}

func (s *InMemoryOutboxStore) Enqueue(_ context.Context, tenantID string, event domain.CloudEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, &OutboxRecord{
		ID:       event.ID,
		TenantID: tenantID,
		Event:    event,
		Status:   "PENDING",
	})
	return nil
}

func (s *InMemoryOutboxStore) Pending() []*OutboxRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*OutboxRecord
	for _, r := range s.records {
		if r.Status == "PENDING" || r.Status == "FAILED" {
			out = append(out, r)
		}
	}
	return out
}

func (s *InMemoryOutboxStore) MarkPublished(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			r.Status = "PUBLISHED"
			return
		}
	}
}

func (s *InMemoryOutboxStore) RecordFailureOrQuarantine(id string, maxRetries int, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			r.RetryCount++
			if r.RetryCount >= maxRetries {
				r.Status = "QUARANTINED"
				s.dlq = append(s.dlq, DeadLetterRecord{
					OriginalEventID: r.ID,
					TenantID:        r.TenantID,
					EventType:       r.Event.Type,
					Event:           r.Event,
					ErrorMessage:    errMsg,
					RetryCount:      r.RetryCount,
				})
			} else {
				r.Status = "FAILED"
			}
			return
		}
	}
}

func (s *InMemoryOutboxStore) DLQ() []DeadLetterRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeadLetterRecord, len(s.dlq))
	copy(out, s.dlq)
	return out
}

// InMemoryResourceServerRegistry stores registered Resource Servers for Authenticated RFC 7662 Introspection.
type InMemoryResourceServerRegistry struct {
	mu      sync.RWMutex
	servers map[string]*agentdomain.ResourceServer
}

func NewInMemoryResourceServerRegistry() *InMemoryResourceServerRegistry {
	return &InMemoryResourceServerRegistry{servers: make(map[string]*agentdomain.ResourceServer)}
}

func (r *InMemoryResourceServerRegistry) Register(rs agentdomain.ResourceServer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := rs
	r.servers[rs.TenantID+":"+rs.ClientID] = &clone
}

func (r *InMemoryResourceServerRegistry) FindByClientID(_ context.Context, tenantID, clientID string) (*agentdomain.ResourceServer, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rs, ok := r.servers[tenantID+":"+clientID]
	if !ok {
		return nil, nil
	}
	clone := *rs
	return &clone, nil
}

