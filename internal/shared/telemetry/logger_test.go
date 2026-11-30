package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/enterprise/agent-delegation-broker/internal/shared/telemetry"
)

func TestLogger_InjectsTraceContextAndRedactsSecrets(t *testing.T) {
	// 1. ARRANGE
	var stdoutBuf, stderrBuf bytes.Buffer
	logger := telemetry.NewLogger("agent-delegation-broker", &stdoutBuf, &stderrBuf)
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	spanID := "00f067aa0ba902b7"
	ctx := telemetry.WithTraceContext(context.Background(), telemetry.TraceContext{
		TraceID:  traceID,
		SpanID:   spanID,
		TenantID: "tenant-1",
		UserID:   "usr_alice",
	})

	// 2. ACT
	logger.Info(ctx, "EXCHANGE_TOKEN", "Minted 5-minute JWT", map[string]any{
		"email":         "alice@acme.corp",
		"authorization": "Bearer eyJhbGciOiJFZERTQSJ9.secret",
		"nested": map[string]any{
			"client_secret": "top-secret",
			"samlResponse":  "<samlp:Response/>",
			"dpop":          "eyJ0eXAiOiJkcG9wK2p3dCJ9",
			"safe_scope":    "invoices:read",
		},
	})
	logger.Error(ctx, "REDIS_ERROR", "Redis unreachable", map[string]any{"err": errors.New("connection refused")})

	// 3. ASSERT
	var infoLog map[string]any
	if err := json.Unmarshal(stdoutBuf.Bytes(), &infoLog); err != nil {
		t.Fatalf("stdout must be valid NDJSON: %v", err)
	}
	if infoLog["trace_id"] != traceID || infoLog["span_id"] != spanID || infoLog["tenant_id"] != "tenant-1" {
		t.Fatalf("missing trace correlation fields: %+v", infoLog)
	}

	logCtx := infoLog["context"].(map[string]any)
	if logCtx["email"] != "a***@acme.corp" {
		t.Fatalf("expected masked email, got %v", logCtx["email"])
	}
	if logCtx["authorization"] != "[REDACTED]" {
		t.Fatalf("expected redacted authorization, got %v", logCtx["authorization"])
	}
	nested := logCtx["nested"].(map[string]any)
	if nested["client_secret"] != "[REDACTED]" || nested["samlResponse"] != "[REDACTED]" || nested["dpop"] != "[REDACTED]" {
		t.Fatalf("expected nested secrets redacted, got %+v", nested)
	}
	if nested["safe_scope"] != "invoices:read" {
		t.Fatalf("safe field should be preserved, got %v", nested["safe_scope"])
	}
	if stderrBuf.Len() == 0 {
		t.Fatalf("expected ERROR log written to stderr")
	}
}

func TestParseTraceparent(t *testing.T) {
	// 1. ARRANGE
	header := telemetry.FormatTraceparent("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7")

	// 2. ACT
	tID, sID, ok := telemetry.ParseTraceparent(header)
	_, _, zeroOK := telemetry.ParseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
	_, _, badOK := telemetry.ParseTraceparent("invalid")

	// 3. ASSERT
	if !ok || tID != "4bf92f3577b34da6a3ce929d0e0e4736" || sID != "00f067aa0ba902b7" {
		t.Fatalf("failed parsing valid traceparent")
	}
	if zeroOK || badOK {
		t.Fatalf("expected all-zero and malformed traceparent to fail")
	}
}

