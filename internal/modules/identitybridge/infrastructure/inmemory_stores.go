package infrastructure

import (
	"context"
	"sync"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
)

// InMemoryReplayCache provides a thread-safe ReplayCachePort for unit tests and local demos.
type InMemoryReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	nowFn   func() time.Time
}

func NewInMemoryReplayCache(nowFn func() time.Time) *InMemoryReplayCache {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &InMemoryReplayCache{
		entries: make(map[string]time.Time),
		nowFn:   nowFn,
	}
}

func (c *InMemoryReplayCache) ClaimOnce(_ context.Context, namespace, key string, ttl time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFn()
	composite := namespace + ":" + key
	if exp, exists := c.entries[composite]; exists && now.Before(exp) {
		return false, nil
	}
	c.entries[composite] = now.Add(ttl)
	return true, nil
}

// InMemoryAuthStateStore stores ephemeral single-use OIDC/SAML login correlation records.
type InMemoryAuthStateStore struct {
	mu           sync.Mutex
	oidcStates   map[string]domain.OidcAuthRequestState
	samlRequests map[string]domain.SamlAuthnRequestState
}

func NewInMemoryAuthStateStore() *InMemoryAuthStateStore {
	return &InMemoryAuthStateStore{
		oidcStates:   make(map[string]domain.OidcAuthRequestState),
		samlRequests: make(map[string]domain.SamlAuthnRequestState),
	}
}

func (s *InMemoryAuthStateStore) SaveOidcState(_ context.Context, state domain.OidcAuthRequestState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oidcStates[state.State] = state
	return nil
}

func (s *InMemoryAuthStateStore) ConsumeOidcState(_ context.Context, stateKey string, now time.Time) (*domain.OidcAuthRequestState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.oidcStates[stateKey]
	if !ok {
		return nil, false, nil
	}
	delete(s.oidcStates, stateKey)
	if !now.Before(st.ExpiresAt) {
		return nil, false, nil
	}
	return &st, true, nil
}

func (s *InMemoryAuthStateStore) SaveSamlRequest(_ context.Context, req domain.SamlAuthnRequestState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.samlRequests[req.RequestID] = req
	return nil
}

func (s *InMemoryAuthStateStore) ConsumeSamlRequest(_ context.Context, requestID string, now time.Time) (*domain.SamlAuthnRequestState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.samlRequests[requestID]
	if !ok {
		return nil, false, nil
	}
	delete(s.samlRequests, requestID)
	if !now.Before(req.ExpiresAt) {
		return nil, false, nil
	}
	return &req, true, nil
}

// InMemoryUserSessionRepo stores authenticated SSO sessions for unit tests and local demos.
type InMemoryUserSessionRepo struct {
	mu       sync.RWMutex
	sessions map[string]*domain.UserSession
}

func NewInMemoryUserSessionRepo() *InMemoryUserSessionRepo {
	return &InMemoryUserSessionRepo{
		sessions: make(map[string]*domain.UserSession),
	}
}

func (r *InMemoryUserSessionRepo) Save(_ context.Context, session *domain.UserSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *session
	r.sessions[session.TenantID+":"+session.ID] = &clone
	return nil
}

func (r *InMemoryUserSessionRepo) FindByID(_ context.Context, tenantID, sessionID string) (*domain.UserSession, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	sess, ok := r.sessions[tenantID+":"+sessionID]
	if !ok {
		return nil, nil
	}
	clone := *sess
	return &clone, nil
}

func (r *InMemoryUserSessionRepo) FindActiveByIdPSessionIndex(_ context.Context, tenantID, idpSessionIndex string) ([]*domain.UserSession, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var matched []*domain.UserSession
	for _, sess := range r.sessions {
		if sess.TenantID == tenantID && sess.IdPSessionIndex == idpSessionIndex && sess.Status == domain.SessionStatusActive {
			clone := *sess
			matched = append(matched, &clone)
		}
	}
	return matched, nil
}

