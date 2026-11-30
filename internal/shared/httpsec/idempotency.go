package httpsec

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

// IdempotencyStore implements Rule 03 & Rule 04 Idempotency-Key lifecycle:
//  1. PROCESSING -> 409 Conflict (blocks concurrent double-click race)
//  2. COMPLETED + identical SHA-256 request hash -> replay cached response with `Idempotent-Replayed: true`
//  3. COMPLETED + different SHA-256 request hash -> 422 IDEMPOTENCY_PAYLOAD_MISMATCH
//  4. 5xx failure -> releases lock so caller can safely retry.

type IdempotencyStatus string

const (
	IdempStatusProcessing IdempotencyStatus = "PROCESSING"
	IdempStatusCompleted  IdempotencyStatus = "COMPLETED"
)

type IdempotencyRecord struct {
	Status       IdempotencyStatus
	RequestHash  string
	ResponseCode int
	ResponseBody []byte
	ExpiresAt    time.Time
}

type IdempotencyResult struct {
	Replayed     bool
	ResponseCode int
	ResponseBody []byte
}

type InMemoryIdempotencyStore struct {
	mu      sync.Mutex
	records map[string]IdempotencyRecord
	ttl     time.Duration
	nowFn   func() time.Time
}

func NewInMemoryIdempotencyStore(ttl time.Duration, nowFn func() time.Time) *InMemoryIdempotencyStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &InMemoryIdempotencyStore{
		records: make(map[string]IdempotencyRecord),
		ttl:     ttl,
		nowFn:   nowFn,
	}
}

func HashRequestBody(rawBody []byte) string {
	sum := sha256.Sum256(rawBody)
	return hex.EncodeToString(sum[:])
}

// AcquireOrReplay attempts to acquire an atomic PROCESSING lock for scopedKey,
// or replays a COMPLETED response if the payload hash matches.
func (s *InMemoryIdempotencyStore) AcquireOrReplay(scopedKey string, rawBody []byte) (*IdempotencyResult, *domainerrors.DomainError) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn().UTC()
	reqHash := HashRequestBody(rawBody)

	if existing, ok := s.records[scopedKey]; ok && now.Before(existing.ExpiresAt) {
		if existing.Status == IdempStatusProcessing {
			return nil, domainerrors.Conflict("IDEMPOTENCY_IN_PROGRESS", "An identical mutating request is currently being processed")
		}
		if existing.RequestHash != reqHash {
			return nil, domainerrors.New(
				"IDEMPOTENCY_PAYLOAD_MISMATCH",
				"Idempotency Payload Mismatch",
				http.StatusUnprocessableEntity,
				"Idempotency-Key was previously used with a different request payload",
				nil,
			)
		}
		bodyCopy := make([]byte, len(existing.ResponseBody))
		copy(bodyCopy, existing.ResponseBody)
		return &IdempotencyResult{
			Replayed:     true,
			ResponseCode: existing.ResponseCode,
			ResponseBody: bodyCopy,
		}, nil
	}

	s.records[scopedKey] = IdempotencyRecord{
		Status:      IdempStatusProcessing,
		RequestHash: reqHash,
		ExpiresAt:   now.Add(60 * time.Second),
	}
	return &IdempotencyResult{Replayed: false}, nil
}

// Complete stores the deterministic response (for statusCode < 500) or releases the lock on 5xx.
func (s *InMemoryIdempotencyStore) Complete(scopedKey string, statusCode int, responseBody []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if statusCode >= 500 {
		delete(s.records, scopedKey)
		return
	}

	existing, ok := s.records[scopedKey]
	if !ok {
		return
	}
	bodyCopy := make([]byte, len(responseBody))
	copy(bodyCopy, responseBody)

	existing.Status = IdempStatusCompleted
	existing.ResponseCode = statusCode
	existing.ResponseBody = bodyCopy
	existing.ExpiresAt = s.nowFn().UTC().Add(s.ttl)
	s.records[scopedKey] = existing
}

