package domainerrors_test

import (
	"testing"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

func TestDomainError_ToProblemDetails(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	err := domainerrors.Forbidden("SCOPE_ESCALATION_DENIED", "Requested scope exceeds authority", map[string]any{
		"rejected_scopes": []string{"admin:delete"},
	})

	// 2. ACT
	problem := err.ToProblemDetails(traceID, "", fixedNow)
	masked := domainerrors.MaskedInternalError(traceID, "", fixedNow)

	// 3. ASSERT
	if problem.Status != 403 || problem.Code != "SCOPE_ESCALATION_DENIED" {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	if problem.Type != "https://broker.enterprise.local/errors/scope-escalation-denied" {
		t.Fatalf("unexpected problem type URI: %s", problem.Type)
	}
	if problem.TraceID != traceID {
		t.Fatalf("expected trace_id %s, got %s", traceID, problem.TraceID)
	}
	if masked.Status != 500 || masked.Code != "INTERNAL_SERVER_ERROR" || masked.TraceID != traceID {
		t.Fatalf("unexpected masked 500 error: %+v", masked)
	}
}

