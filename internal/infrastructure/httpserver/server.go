package httpserver

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	delegationapp "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	delinfra "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/infrastructure"
	revocationapp "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/application"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/httpsec"
	"github.com/enterprise/agent-delegation-broker/internal/shared/telemetry"
)

// TenantResolver maps URL tenant slugs (e.g. "acme") to verified tenant UUIDs and transmitter trust config.
type TenantRouteConfig struct {
	TenantID          string
	Slug              string
	IssuerBaseURL     string
	SsfIssuer         string
	SsfTransmitterKey map[string]ed25519.PublicKey
	ScimWebhookSecret string
}

type BrokerServerDeps struct {
	BaseURL          string
	EnableSwaggerUI  bool
	Logger           *telemetry.Logger
	TenantsBySlug    map[string]TenantRouteConfig
	DelegationSvc    *delegationapp.DelegationBrokerService
	RevocationSvc    *revocationapp.RevocationService
	DelegationStore  *delinfra.InMemoryDelegationStore
	RateLimiter      *httpsec.SlidingWindowRateLimiter
	IdempotencyStore *httpsec.InMemoryIdempotencyStore
	NowFn            func() time.Time
}

type BrokerServer struct {
	deps   BrokerServerDeps
	router http.Handler
}

func NewBrokerServer(deps BrokerServerDeps) *BrokerServer {
	if deps.NowFn == nil {
		deps.NowFn = func() time.Time { return time.Now().UTC() }
	}
	if deps.RateLimiter == nil {
		deps.RateLimiter = httpsec.NewSlidingWindowRateLimiter(120, time.Minute, deps.NowFn)
	}
	if deps.IdempotencyStore == nil {
		deps.IdempotencyStore = httpsec.NewInMemoryIdempotencyStore(24*time.Hour, deps.NowFn)
	}

	s := &BrokerServer{deps: deps}
	mux := http.NewServeMux()

	// Operational & Contract Endpoints
	mux.HandleFunc("GET /livez", s.handleLivez)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /api/openapi.json", serveOpenAPIJSON)
	if deps.EnableSwaggerUI {
		mux.HandleFunc("GET /api/docs", serveSwaggerUIHTML)
	}

	// Per-Tenant Discovery & OAuth/SSF Protocol Endpoints
	mux.HandleFunc("GET /t/{tenant}/.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("GET /t/{tenant}/.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("POST /t/{tenant}/oauth/token", s.handleTokenExchange)
	mux.HandleFunc("POST /t/{tenant}/oauth/introspect", s.handleIntrospect)
	mux.HandleFunc("POST /t/{tenant}/ssf/events", s.handleSsfEvents)
	mux.HandleFunc("POST /t/{tenant}/webhooks/scim", s.handleScimWebhook)

	// Control Plane Management APIs (v1 + Idempotency-Key + Cursor Pagination)
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/delegations", s.handleCreateDelegation)
	mux.HandleFunc("POST /api/v1/tenants/{tenant}/revocations/kill-switch", s.handleKillSwitch)
	mux.HandleFunc("GET /api/v1/tenants/{tenant}/audit-logs", s.handleListAuditLogs)

	s.router = s.withTraceAndSecurityHeaders(mux)
	return s
}

func (s *BrokerServer) Handler() http.Handler {
	return s.router
}

func (s *BrokerServer) withTraceAndSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		traceID, _, ok := telemetry.ParseTraceparent(r.Header.Get("traceparent"))
		if !ok {
			traceID = telemetry.GenerateTraceID()
		}
		spanID := telemetry.GenerateSpanID()
		ctx := telemetry.WithTraceContext(r.Context(), telemetry.TraceContext{
			TraceID: traceID,
			SpanID:  spanID,
		})

		// Mandatory OWASP A05 Security Headers & W3C Trace Correlation Headers
		w.Header().Set("X-Trace-Id", traceID)
		w.Header().Set("traceparent", telemetry.FormatTraceparent(traceID, spanID))
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "geolocation=(), camera=(), microphone=()")

		next.ServeHTTP(w, r.WithContext(ctx))

		if s.deps.Logger != nil {
			s.deps.Logger.Info(ctx, "HTTP_REQUEST", r.Method+" "+r.URL.Path, map[string]any{
				"method":      r.Method,
				"path":        r.URL.Path,
				"duration_ms": float64(time.Since(start).Microseconds()) / 1000.0,
			})
		}
	})
}

func (s *BrokerServer) resolveTenant(w http.ResponseWriter, r *http.Request) (TenantRouteConfig, bool) {
	slug := r.PathValue("tenant")
	cfg, ok := s.deps.TenantsBySlug[slug]
	if !ok {
		s.writeDomainError(w, r, domainerrors.NotFound("Unknown tenant slug"))
		return TenantRouteConfig{}, false
	}
	return cfg, true
}

func (s *BrokerServer) handleLivez(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "alive", "time": s.deps.NowFn().UTC().Format(time.RFC3339)})
}

func (s *BrokerServer) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "time": s.deps.NowFn().UTC().Format(time.RFC3339)})
}

func (s *BrokerServer) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	base := strings.TrimRight(s.baseURLFor(cfg), "/")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                              base,
		"jwks_uri":                            base + "/.well-known/jwks.json",
		"token_endpoint":                      base + "/oauth/token",
		"introspection_endpoint":              base + "/oauth/introspect",
		"grant_types_supported":               []string{delegationapp.GrantTypeTokenExchange},
		"token_endpoint_auth_methods_supported": []string{"private_key_jwt"},
		"dpop_signing_alg_values_supported":   []string{"EdDSA"},
	})
}

func (s *BrokerServer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	ring, err := s.deps.DelegationStore.GetKeyRing(r.Context(), cfg.TenantID)
	if err != nil || ring == nil {
		s.writeMasked500(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, ring.ExportJWKS())
}

func (s *BrokerServer) handleTokenExchange(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}

	decision := s.deps.RateLimiter.Allow("token:" + cfg.TenantID + ":" + r.RemoteAddr)
	httpsec.WriteRateLimitHeaders(w, decision)
	if !decision.Allowed {
		s.writeDomainError(w, r, domainerrors.New("RATE_LIMIT_EXCEEDED", "Too Many Requests", http.StatusTooManyRequests, "Token exchange rate limit exceeded", nil))
		return
	}

	var req struct {
		GrantType           string   `json:"grant_type"`
		ClientID            string   `json:"client_id"`
		ClientAssertion     string   `json:"client_assertion"`
		DelegationGrantID   string   `json:"delegation_grant_id"`
		SubjectToken        string   `json:"subject_token"`
		SubjectTokenType    string   `json:"subject_token_type"`
		Resource            string   `json:"resource"`
		Scopes              []string `json:"scopes"`
		RequestedTTLSeconds int      `json:"requested_ttl_seconds"`
		HitlApprovalID      string   `json:"hitl_approval_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		s.writeDomainError(w, r, domainerrors.Validation("Malformed JSON body for token exchange", nil))
		return
	}

	tokenEndpointURL := strings.TrimRight(s.baseURLFor(cfg), "/") + "/oauth/token"
	out, domErr, sysErr := s.deps.DelegationSvc.ExchangeDelegationToken(r.Context(), delegationapp.ExchangeTokenInput{
		TenantID:            cfg.TenantID,
		TokenEndpointURL:    tokenEndpointURL,
		GrantType:           req.GrantType,
		ClientID:            req.ClientID,
		ClientAssertion:     req.ClientAssertion,
		DPoPProof:           r.Header.Get("DPoP"),
		DelegationGrantID:   req.DelegationGrantID,
		SubjectToken:        req.SubjectToken,
		SubjectTokenType:    req.SubjectTokenType,
		RequestedAudience:   req.Resource,
		RequestedScopes:     req.Scopes,
		RequestedTTLSeconds: req.RequestedTTLSeconds,
		HitlApprovalID:      req.HitlApprovalID,
	})
	if domErr != nil {
		s.writeDomainError(w, r, domErr)
		return
	}
	if sysErr != nil {
		s.writeMasked500(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

func (s *BrokerServer) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}

	var req struct {
		ClientID        string `json:"client_id"`
		ClientAssertion string `json:"client_assertion"`
		Token           string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		s.writeDomainError(w, r, domainerrors.Validation("Malformed JSON body for introspection", nil))
		return
	}

	introspectURL := strings.TrimRight(s.baseURLFor(cfg), "/") + "/oauth/introspect"
	out, domErr, sysErr := s.deps.RevocationSvc.IntrospectToken(r.Context(), revocationapp.IntrospectInput{
		TenantID:              cfg.TenantID,
		IntrospectEndpointURL: introspectURL,
		ResourceServerClient:  req.ClientID,
		ClientAssertion:       req.ClientAssertion,
		Token:                 req.Token,
	})
	if domErr != nil {
		s.writeDomainError(w, r, domErr)
		return
	}
	if sysErr != nil {
		s.writeDomainError(w, r, domainerrors.New("REVOCATION_STORE_UNAVAILABLE", "Service Unavailable", http.StatusServiceUnavailable, "Revocation verification temporarily unavailable", nil))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (s *BrokerServer) handleSsfEvents(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	rawBytes, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		s.writeDomainError(w, r, domainerrors.Validation("Unable to read SET body", nil))
		return
	}
	res, domErr, sysErr := s.deps.RevocationSvc.HandleSsfCaepEvent(
		r.Context(),
		cfg.TenantID,
		cfg.SsfIssuer,
		strings.TrimRight(s.baseURLFor(cfg), "/"),
		strings.TrimSpace(string(rawBytes)),
		cfg.SsfTransmitterKey,
	)
	if domErr != nil {
		s.writeDomainError(w, r, domErr)
		return
	}
	if sysErr != nil {
		s.writeMasked500(w, r)
		return
	}
	if res.IdempotentDuplicate {
		w.Header().Set("Idempotent-Duplicate", "true")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "idempotent_duplicate": res.IdempotentDuplicate})
}

func (s *BrokerServer) handleScimWebhook(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		s.writeDomainError(w, r, domainerrors.Validation("Unable to read webhook body", nil))
		return
	}
	ts, parseErr := strconv.ParseInt(r.Header.Get("X-Webhook-Timestamp"), 10, 64)
	if parseErr != nil {
		s.writeDomainError(w, r, domainerrors.Unauthorized("WEBHOOK_TIMESTAMP_INVALID", "Missing or invalid X-Webhook-Timestamp header"))
		return
	}
	sig := r.Header.Get("X-Webhook-Signature")

	res, domErr, sysErr := s.deps.RevocationSvc.HandleSignedScimWebhook(
		r.Context(), cfg.TenantID, "scim", cfg.ScimWebhookSecret, ts, sig, rawBody,
	)
	if domErr != nil {
		s.writeDomainError(w, r, domErr)
		return
	}
	if sysErr != nil {
		s.writeMasked500(w, r)
		return
	}
	if res.IdempotentDuplicate {
		w.Header().Set("Idempotent-Duplicate", "true")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "idempotent_duplicate": res.IdempotentDuplicate})
}

func (s *BrokerServer) handleCreateDelegation(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	idempKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idempKey == "" {
		s.writeDomainError(w, r, domainerrors.New("MISSING_IDEMPOTENCY_KEY", "Bad Request", http.StatusBadRequest, "Idempotency-Key header is mandatory on state-mutating endpoints", nil))
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		s.writeDomainError(w, r, domainerrors.Validation("Unable to read request body", nil))
		return
	}

	scopedKey := "idemp:" + cfg.TenantID + ":POST:delegations:" + idempKey
	idempRes, idempErr := s.deps.IdempotencyStore.AcquireOrReplay(scopedKey, rawBody)
	if idempErr != nil {
		s.writeDomainError(w, r, idempErr)
		return
	}
	if idempRes.Replayed {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(idempRes.ResponseCode)
		_, _ = w.Write(idempRes.ResponseBody)
		return
	}

	var req struct {
		UserSessionID      string   `json:"user_session_id"`
		AgentClientID      string   `json:"agent_client_id"`
		TargetAudience     string   `json:"target_audience"`
		DelegatedScopes    []string `json:"delegated_scopes"`
		AllowSubDelegation bool     `json:"allow_sub_delegation"`
		DurationSeconds    int      `json:"duration_seconds"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		s.deps.IdempotencyStore.Complete(scopedKey, http.StatusUnprocessableEntity, nil)
		s.writeDomainError(w, r, domainerrors.Validation("Malformed delegation creation payload", nil))
		return
	}

	grant, domErr, sysErr := s.deps.DelegationSvc.CreateDelegationGrant(r.Context(), delegationapp.CreateGrantInput{
		TenantID:           cfg.TenantID,
		UserSessionID:      req.UserSessionID,
		AgentClientID:      req.AgentClientID,
		TargetAudience:     req.TargetAudience,
		DelegatedScopes:    req.DelegatedScopes,
		AllowSubDelegation: req.AllowSubDelegation,
		Duration:           time.Duration(req.DurationSeconds) * time.Second,
	})
	if domErr != nil {
		s.deps.IdempotencyStore.Complete(scopedKey, domErr.Status, nil)
		s.writeDomainError(w, r, domErr)
		return
	}
	if sysErr != nil {
		s.deps.IdempotencyStore.Complete(scopedKey, http.StatusInternalServerError, nil)
		s.writeMasked500(w, r)
		return
	}

	tc := telemetry.FromContext(r.Context())
	respObj := map[string]any{
		"data": map[string]any{
			"id":               grant.ID,
			"agent_client_id":  grant.AgentClientID,
			"target_audience":  grant.TargetAudience,
			"delegated_scopes": grant.DelegatedScopes,
			"status":           grant.Status,
			"expires_at":       grant.ExpiresAt.Format(time.RFC3339),
		},
		"meta": map[string]any{"trace_id": tc.TraceID},
	}
	respBytes, _ := json.Marshal(respObj)
	s.deps.IdempotencyStore.Complete(scopedKey, http.StatusCreated, respBytes)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(respBytes)
}

func (s *BrokerServer) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	var req struct {
		ActorID string `json:"actor_id"`
		Reason  string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
	if req.ActorID == "" {
		req.ActorID = "tenant-admin"
	}
	if req.Reason == "" {
		req.Reason = "EMERGENCY_KILL_SWITCH"
	}

	newEpoch, err := s.deps.RevocationSvc.TriggerTenantEmergencyKillSwitch(r.Context(), cfg.TenantID, req.ActorID, req.Reason)
	if err != nil {
		s.writeMasked500(w, r)
		return
	}
	tc := telemetry.FromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{"tenant_id": cfg.TenantID, "new_revocation_epoch": newEpoch},
		"meta": map[string]any{"trace_id": tc.TraceID},
	})
}

func (s *BrokerServer) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.resolveTenant(w, r)
	if !ok {
		return
	}
	limit := 20
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= 100 {
			limit = parsed
		}
	}
	all := s.deps.DelegationStore.Audits()
	filtered := make([]delegationapp.AuditRecord, 0, len(all))
	for _, a := range all {
		if a.TenantID == cfg.TenantID {
			filtered = append(filtered, a)
		}
	}
	hasMore := len(filtered) > limit
	if hasMore {
		filtered = filtered[:limit]
	}

	tc := telemetry.FromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"data": filtered,
		"meta": map[string]any{
			"limit":    limit,
			"has_more": hasMore,
			"trace_id": tc.TraceID,
		},
	})
}

func (s *BrokerServer) baseURLFor(cfg TenantRouteConfig) string {
	if cfg.IssuerBaseURL != "" {
		return cfg.IssuerBaseURL
	}
	return strings.TrimRight(s.deps.BaseURL, "/") + "/t/" + cfg.Slug
}

func (s *BrokerServer) writeDomainError(w http.ResponseWriter, r *http.Request, domErr *domainerrors.DomainError) {
	tc := telemetry.FromContext(r.Context())
	if s.deps.Logger != nil {
		s.deps.Logger.Warn(r.Context(), domErr.Code, domErr.Detail, domErr.Metadata)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(domErr.Status)
	_ = json.NewEncoder(w).Encode(domErr.ToProblemDetails(tc.TraceID, "", s.deps.NowFn()))
}

func (s *BrokerServer) writeMasked500(w http.ResponseWriter, r *http.Request) {
	tc := telemetry.FromContext(r.Context())
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(domainerrors.MaskedInternalError(tc.TraceID, "", s.deps.NowFn()))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

