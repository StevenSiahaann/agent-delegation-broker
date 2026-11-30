package uuidv7_test

import (
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

func TestUUIDv7_GenerateValidateAndExtractTimestamp(t *testing.T) {
	// 1. ARRANGE
	before := time.Now().UTC().Add(-time.Second)

	// 2. ACT
	id1, err1 := uuidv7.New()
	id2 := uuidv7.MustNew()
	ts, ok := uuidv7.ExtractTimestamp(id1)

	// 3. ASSERT
	if err1 != nil {
		t.Fatalf("unexpected error: %v", err1)
	}
	if !uuidv7.IsValid(id1) || !uuidv7.IsValid(id2) {
		t.Fatalf("generated IDs should be valid UUIDv7: %s, %s", id1, id2)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct UUIDv7s, got duplicate %s", id1)
	}
	if !ok || ts.Before(before) {
		t.Fatalf("extracted timestamp invalid: ok=%v ts=%v", ok, ts)
	}
	if uuidv7.IsValid("550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("UUIDv4 must not validate as UUIDv7")
	}
	if _, valid := uuidv7.ExtractTimestamp("not-a-uuid"); valid {
		t.Fatalf("malformed string must not extract timestamp")
	}
}

