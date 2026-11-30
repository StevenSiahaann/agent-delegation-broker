package domainerrors

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ProblemDetails implements RFC 7807 Problem Details for HTTP APIs (Rule 03 & Rule 12).
type ProblemDetails struct {
	Type      string         `json:"type"`
	Title     string         `json:"title"`
	Status    int            `json:"status"`
	Detail    string         `json:"detail"`
	Code      string         `json:"code"`
	TraceID   string         `json:"trace_id"`
	Timestamp string         `json:"timestamp"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// DomainError represents an expected, deterministic business rule violation (4xx, WARN log).
// Unexpected technical failures MUST NOT use DomainError; they are masked as 500 at the HTTP boundary.
type DomainError struct {
	Code     string
	Title    string
	Status   int
	Detail   string
	Metadata map[string]any
}

func (e *DomainError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

func (e *DomainError) ToProblemDetails(traceID, baseErrorURI string, now time.Time) ProblemDetails {
	if baseErrorURI == "" {
		baseErrorURI = "https://broker.enterprise.local/errors"
	}
	slug := strings.ReplaceAll(strings.ToLower(e.Code), "_", "-")
	return ProblemDetails{
		Type:      fmt.Sprintf("%s/%s", strings.TrimRight(baseErrorURI, "/"), slug),
		Title:     e.Title,
		Status:    e.Status,
		Detail:    e.Detail,
		Code:      e.Code,
		TraceID:   traceID,
		Timestamp: now.UTC().Format(time.RFC3339Nano),
		Metadata:  e.Metadata,
	}
}

func New(code, title string, status int, detail string, metadata map[string]any) *DomainError {
	return &DomainError{
		Code:     code,
		Title:    title,
		Status:   status,
		Detail:   detail,
		Metadata: metadata,
	}
}

func Validation(detail string, metadata map[string]any) *DomainError {
	return New("VALIDATION_ERROR", "Validation Error", http.StatusUnprocessableEntity, detail, metadata)
}

func Unauthorized(code, detail string) *DomainError {
	if code == "" {
		code = "UNAUTHORIZED"
	}
	return New(code, "Unauthorized", http.StatusUnauthorized, detail, nil)
}

func Forbidden(code, detail string, metadata map[string]any) *DomainError {
	if code == "" {
		code = "FORBIDDEN"
	}
	return New(code, "Forbidden", http.StatusForbidden, detail, metadata)
}

func Conflict(code, detail string) *DomainError {
	if code == "" {
		code = "CONFLICT"
	}
	return New(code, "Conflict", http.StatusConflict, detail, nil)
}

func NotFound(detail string) *DomainError {
	return New("NOT_FOUND", "Not Found", http.StatusNotFound, detail, nil)
}

// MaskedInternalError produces a safe RFC 7807 500 payload without leaking stack traces or SQL details.
func MaskedInternalError(traceID, baseErrorURI string, now time.Time) ProblemDetails {
	if baseErrorURI == "" {
		baseErrorURI = "https://broker.enterprise.local/errors"
	}
	return ProblemDetails{
		Type:      fmt.Sprintf("%s/internal-server-error", strings.TrimRight(baseErrorURI, "/")),
		Title:     "Internal Server Error",
		Status:    http.StatusInternalServerError,
		Detail:    "An unexpected internal error occurred. Reference trace_id when contacting support.",
		Code:      "INTERNAL_SERVER_ERROR",
		TraceID:   traceID,
		Timestamp: now.UTC().Format(time.RFC3339Nano),
	}
}

