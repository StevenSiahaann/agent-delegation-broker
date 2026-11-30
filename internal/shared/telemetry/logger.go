package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

// TraceContext carries W3C Trace Context and security principal metadata inside context.Context (Rule 05).
type TraceContext struct {
	TraceID  string
	SpanID   string
	TenantID string
	UserID   string
	ActorID  string
}

type traceCtxKey struct{}

var (
	sensitiveKeyPattern = regexp.MustCompile(`(?i)password|passphrase|secret|token|authorization|api[-_]?key|credit[-_]?card|card[-_]?number|cvv|pin|nik|ssn|private[-_]?key|private[-_]?jwk|assertion|saml[-_]?response|dpop|cookie|set-cookie`)
	emailKeyPattern     = regexp.MustCompile(`(?i)^email$|user_?email`)
	traceparentPattern  = regexp.MustCompile(`^00-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-[0-9a-fA-F]{2}$`)
	allZerosPattern     = regexp.MustCompile(`^0+$`)
)

func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

func FromContext(ctx context.Context) TraceContext {
	if ctx == nil {
		return TraceContext{}
	}
	if tc, ok := ctx.Value(traceCtxKey{}).(TraceContext); ok {
		return tc
	}
	return TraceContext{}
}

func GenerateTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func GenerateSpanID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func FormatTraceparent(traceID, spanID string) string {
	return fmt.Sprintf("00-%s-%s-01", traceID, spanID)
}

func ParseTraceparent(header string) (traceID string, parentSpanID string, ok bool) {
	matches := traceparentPattern.FindStringSubmatch(strings.TrimSpace(header))
	if len(matches) != 3 {
		return "", "", false
	}
	tID := strings.ToLower(matches[1])
	sID := strings.ToLower(matches[2])
	if allZerosPattern.MatchString(tID) || allZerosPattern.MatchString(sID) {
		return "", "", false
	}
	return tID, sID, true
}

func MaskEmail(email string) string {
	at := strings.IndexByte(email, '@')
	if at <= 1 {
		return "***@***"
	}
	return fmt.Sprintf("%c***@%s", email[0], email[at+1:])
}

// RedactMap recursively scrubs Tier-3 PII and Tier-4 secrets before serialization (Rule 14).
func RedactMap(in map[string]any) map[string]any {
	return redactMapDepth(in, 0)
}

func redactMapDepth(in map[string]any, depth int) map[string]any {
	if in == nil {
		return nil
	}
	if depth > 8 {
		return map[string]any{"_truncated": "[MAX_DEPTH_EXCEEDED]"}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if sensitiveKeyPattern.MatchString(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if emailKeyPattern.MatchString(k) {
			if s, ok := v.(string); ok {
				out[k] = MaskEmail(s)
				continue
			}
		}
		out[k] = redactValue(v, depth+1)
	}
	return out
}

func redactValue(v any, depth int) any {
	if depth > 8 {
		return "[MAX_DEPTH_EXCEEDED]"
	}
	switch typed := v.(type) {
	case map[string]any:
		return redactMapDepth(typed, depth)
	case []any:
		res := make([]any, len(typed))
		for i, elem := range typed {
			res[i] = redactValue(elem, depth+1)
		}
		return res
	case error:
		return typed.Error()
	default:
		return v
	}
}

// Logger emits single-line NDJSON logs via stdlib log/slog with automatic W3C trace injection.
type Logger struct {
	service string
	stdout  *slog.Logger
	stderr  *slog.Logger
}

func NewLogger(service string, stdoutW, stderrW io.Writer) *Logger {
	if stdoutW == nil {
		stdoutW = os.Stdout
	}
	if stderrW == nil {
		stderrW = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: slog.LevelDebug}
	return &Logger{
		service: service,
		stdout:  slog.New(slog.NewJSONHandler(stdoutW, opts)),
		stderr:  slog.New(slog.NewJSONHandler(stderrW, opts)),
	}
}

func (l *Logger) emit(ctx context.Context, level slog.Level, action, message string, fields map[string]any) {
	tc := FromContext(ctx)
	traceID := tc.TraceID
	if traceID == "" {
		traceID = "00000000000000000000000000000000"
	}
	spanID := tc.SpanID
	if spanID == "" {
		spanID = "0000000000000000"
	}

	attrs := []any{
		slog.String("service", l.service),
		slog.String("trace_id", traceID),
		slog.String("span_id", spanID),
		slog.String("action", action),
	}
	if tc.TenantID != "" {
		attrs = append(attrs, slog.String("tenant_id", tc.TenantID))
	}
	if tc.UserID != "" {
		attrs = append(attrs, slog.String("user_id", tc.UserID))
	}
	if tc.ActorID != "" {
		attrs = append(attrs, slog.String("actor_id", tc.ActorID))
	}
	if len(fields) > 0 {
		attrs = append(attrs, slog.Any("context", RedactMap(fields)))
	}

	target := l.stdout
	if level >= slog.LevelError {
		target = l.stderr
	}
	target.Log(ctx, level, message, attrs...)
}

func (l *Logger) Debug(ctx context.Context, action, message string, fields map[string]any) {
	l.emit(ctx, slog.LevelDebug, action, message, fields)
}

func (l *Logger) Info(ctx context.Context, action, message string, fields map[string]any) {
	l.emit(ctx, slog.LevelInfo, action, message, fields)
}

func (l *Logger) Warn(ctx context.Context, action, message string, fields map[string]any) {
	l.emit(ctx, slog.LevelWarn, action, message, fields)
}

func (l *Logger) Error(ctx context.Context, action, message string, fields map[string]any) {
	l.emit(ctx, slog.LevelError, action, message, fields)
}

