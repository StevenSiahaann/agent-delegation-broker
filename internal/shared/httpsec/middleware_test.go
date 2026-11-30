package httpsec_test

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/shared/httpsec"
)

func TestSlidingWindowRateLimiter_HeadersAnd429Enforcement(t *testing.T) {
	// 1. ARRANGE
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	limiter := httpsec.NewSlidingWindowRateLimiter(2, time.Minute, func() time.Time { return now })

	// 2. ACT
	d1 := limiter.Allow("agent:finance-copilot")
	d2 := limiter.Allow("agent:finance-copilot")
	d3 := limiter.Allow("agent:finance-copilot")

	rec := httptest.NewRecorder()
	httpsec.WriteRateLimitHeaders(rec, d3)

	// Advance window -> allowed again
	now = now.Add(61 * time.Second)
	d4 := limiter.Allow("agent:finance-copilot")

	// 3. ASSERT
	if !d1.Allowed || d1.Remaining != 1 || !d2.Allowed || d2.Remaining != 0 {
		t.Fatalf("unexpected allow decisions: d1=%+v d2=%+v", d1, d2)
	}
	if d3.Allowed || d3.RetryAfterSeconds < 1 {
		t.Fatalf("expected 3rd call to be rate-limited, got %+v", d3)
	}
	if rec.Header().Get("RateLimit-Limit") != "2" || rec.Header().Get("RateLimit-Remaining") != "0" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("missing required IETF RateLimit-* headers: %+v", rec.Header())
	}
	if !d4.Allowed {
		t.Fatalf("expected request after sliding window to succeed")
	}
}

func TestIdempotencyStore_LifecycleReplayConflictMismatchAnd5xxRelease(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	store := httpsec.NewInMemoryIdempotencyStore(24*time.Hour, func() time.Time { return fixedNow })
	key := "idemp:tenant-1:POST:/api/v1/delegations:key-123"
	body := []byte(`{"agent_client_id":"finance-copilot"}`)

	// 2. ACT
	first, err1 := store.AcquireOrReplay(key, body)
	_, inFlightErr := store.AcquireOrReplay(key, body) // concurrent double-click -> 409

	store.Complete(key, 201, []byte(`{"data":{"id":"grant-1"}}`))
	replayed, errReplay := store.AcquireOrReplay(key, body)
	_, mismatchErr := store.AcquireOrReplay(key, []byte(`{"agent_client_id":"different-agent"}`))

	// 5xx releases lock for safe retry
	key500 := "idemp:tenant-1:POST:/api/v1/delegations:key-500"
	_, _ = store.AcquireOrReplay(key500, body)
	store.Complete(key500, 503, nil)
	retryAfter500, errRetry := store.AcquireOrReplay(key500, body)

	// 3. ASSERT
	if err1 != nil || first.Replayed {
		t.Fatalf("first acquire must succeed without replay")
	}
	if inFlightErr == nil || inFlightErr.Status != 409 || inFlightErr.Code != "IDEMPOTENCY_IN_PROGRESS" {
		t.Fatalf("expected 409 IDEMPOTENCY_IN_PROGRESS, got %v", inFlightErr)
	}
	if errReplay != nil || !replayed.Replayed || replayed.ResponseCode != 201 {
		t.Fatalf("expected 201 cached replay, got %+v err=%v", replayed, errReplay)
	}
	if mismatchErr == nil || mismatchErr.Status != 422 || mismatchErr.Code != "IDEMPOTENCY_PAYLOAD_MISMATCH" {
		t.Fatalf("expected 422 IDEMPOTENCY_PAYLOAD_MISMATCH, got %v", mismatchErr)
	}
	if errRetry != nil || retryAfter500.Replayed {
		t.Fatalf("5xx failure must release lock for safe client retry")
	}
}

