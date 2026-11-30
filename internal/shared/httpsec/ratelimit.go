package httpsec

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// SlidingWindowRateLimiter implements Rule 13 Multi-Tier Rate Limiting with
// IETF RateLimit-* headers and Retry-After on HTTP 429 Too Many Requests.
type RateLimitDecision struct {
	Allowed           bool
	Limit             int
	Remaining         int
	ResetEpochSeconds int64
	RetryAfterSeconds int
}

type SlidingWindowRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string][]time.Time
	nowFn   func() time.Time
}

func NewSlidingWindowRateLimiter(limit int, window time.Duration, nowFn func() time.Time) *SlidingWindowRateLimiter {
	if limit <= 0 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &SlidingWindowRateLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
		nowFn:   nowFn,
	}
}

func (l *SlidingWindowRateLimiter) Allow(key string) RateLimitDecision {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn().UTC()
	cutoff := now.Add(-l.window)

	entries := l.buckets[key]
	pruned := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}

	if len(pruned) >= l.limit {
		l.buckets[key] = pruned
		oldest := pruned[0]
		resetAt := oldest.Add(l.window)
		retrySec := int(resetAt.Sub(now).Seconds()) + 1
		if retrySec < 1 {
			retrySec = 1
		}
		return RateLimitDecision{
			Allowed:           false,
			Limit:             l.limit,
			Remaining:         0,
			ResetEpochSeconds: resetAt.Unix(),
			RetryAfterSeconds: retrySec,
		}
	}

	pruned = append(pruned, now)
	l.buckets[key] = pruned
	resetAt := pruned[0].Add(l.window)
	return RateLimitDecision{
		Allowed:           true,
		Limit:             l.limit,
		Remaining:         l.limit - len(pruned),
		ResetEpochSeconds: resetAt.Unix(),
		RetryAfterSeconds: 0,
	}
}

func WriteRateLimitHeaders(w http.ResponseWriter, d RateLimitDecision) {
	w.Header().Set("RateLimit-Limit", strconv.Itoa(d.Limit))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(d.Remaining))
	w.Header().Set("RateLimit-Reset", strconv.FormatInt(d.ResetEpochSeconds, 10))
	if !d.Allowed && d.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(d.RetryAfterSeconds))
	}
}

