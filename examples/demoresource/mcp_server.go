package demoresource

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

// DemoMCPResourceServer simulates a protected downstream MCP Tool Gateway implementing:
//  1. RFC 9728 OAuth 2.0 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
//  2. WWW-Authenticate discovery challenge on HTTP 401 (MCP Authorization Spec 2025-2026)
//  3. RFC 9449 DPoP proof-of-possession verification (`cnf.jkt` + `ath` SHA-256 access token hash)
//  4. Authenticated RFC 7662 live Fail-Closed introspection against the Agent Delegation Broker.
type DemoMCPResourceServer struct {
	Server               *httptest.Server
	AudienceURI          string
	ResourceServerClient string
	RSPrivateKey         ed25519.PrivateKey
	BrokerIssuerURL      string
	BrokerIntrospectURL  string
	HTTPClient           *http.Client
	NowFn                func() time.Time
}

type MCPConfig struct {
	AudienceURI          string
	ResourceServerClient string
	RSPrivateKey         ed25519.PrivateKey
	BrokerIssuerURL      string
	BrokerIntrospectURL  string
	HTTPClient           *http.Client
	NowFn                func() time.Time
}

func Start(cfg MCPConfig) *DemoMCPResourceServer {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cfg.NowFn == nil {
		cfg.NowFn = func() time.Time { return time.Now().UTC() }
	}

	rs := &DemoMCPResourceServer{
		AudienceURI:          cfg.AudienceURI,
		ResourceServerClient: cfg.ResourceServerClient,
		RSPrivateKey:         cfg.RSPrivateKey,
		BrokerIssuerURL:      cfg.BrokerIssuerURL,
		BrokerIntrospectURL:  cfg.BrokerIntrospectURL,
		HTTPClient:           cfg.HTTPClient,
		NowFn:                cfg.NowFn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", rs.handleProtectedResourceMetadata)
	mux.HandleFunc("POST /mcp/tools/read_invoice", rs.requireToolAuth("invoices:read", rs.handleReadInvoice))
	mux.HandleFunc("POST /mcp/tools/transfer_payment", rs.requireToolAuth("payments:transfer", rs.handleTransferPayment))

	rs.Server = httptest.NewServer(mux)
	return rs
}

func (rs *DemoMCPResourceServer) Close() {
	if rs.Server != nil {
		rs.Server.Close()
	}
}

func (rs *DemoMCPResourceServer) handleProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 rs.AudienceURI,
		"authorization_servers":    []string{rs.BrokerIssuerURL},
		"scopes_supported":         []string{"invoices:read", "reports:summary", "payments:transfer"},
		"bearer_methods_supported": []string{"header"},
		"dpop_signing_alg_values_supported": []string{"EdDSA"},
	})
}

type introspectResponse struct {
	Active           bool                                `json:"active"`
	Sub              string                              `json:"sub"`
	Aud              string                              `json:"aud"`
	Scope            string                              `json:"scope"`
	JTI              string                              `json:"jti"`
	Act              *delegationdomain.ActorClaimNode    `json:"act"`
	Cnf              *delegationdomain.ConfirmationClaim `json:"cnf"`
	RevocationReason string                              `json:"revocation_reason"`
}

func (rs *DemoMCPResourceServer) requireToolAuth(
	requiredScope string,
	next func(w http.ResponseWriter, r *http.Request, claims introspectResponse),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if authHeader == "" {
			// RFC 9728 + MCP Authorization challenge pointing clients to protected resource metadata
			w.Header().Set(
				"WWW-Authenticate",
				fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource", scope="%s"`, rs.Server.URL, requiredScope),
			)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized", "detail": "Missing Authorization header"})
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
			http.Error(w, `{"error":"invalid_authorization_header"}`, http.StatusUnauthorized)
			return
		}
		scheme := strings.TrimSpace(parts[0])
		rawToken := strings.TrimSpace(parts[1])

		// Live Fail-Closed Authenticated RFC 7662 Introspection against Delegation Broker
		now := rs.NowFn().UTC()
		rsAssertion, _, err := agentdomain.SignClientAssertion(rs.ResourceServerClient, rs.BrokerIntrospectURL, rs.RSPrivateKey, now)
		if err != nil {
			http.Error(w, `{"error":"internal_assertion_error"}`, http.StatusInternalServerError)
			return
		}

		reqBody, _ := json.Marshal(map[string]any{
			"client_id":        rs.ResourceServerClient,
			"client_assertion": rsAssertion,
			"token":            rawToken,
		})
		resp, err := rs.HTTPClient.Post(rs.BrokerIntrospectURL, "application/json", bytes.NewReader(reqBody))
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				_ = resp.Body.Close()
			}
			http.Error(w, `{"error":"introspection_unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()

		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		var intro introspectResponse
		if err := json.Unmarshal(rawResp, &intro); err != nil || !intro.Active {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":             "token_inactive",
				"revocation_reason": intro.RevocationReason,
			})
			return
		}

		// Enforce RFC 9449 DPoP proof when token is sender-constrained (`cnf.jkt` present)
		if intro.Cnf != nil && intro.Cnf.JKT != "" {
			if !strings.EqualFold(scheme, "DPoP") {
				http.Error(w, `{"error":"dpop_scheme_required"}`, http.StatusUnauthorized)
				return
			}
			dpopProof := strings.TrimSpace(r.Header.Get("DPoP"))
			targetHTU := rs.Server.URL + r.URL.Path
			verifiedDPoP, dpopErr := agentdomain.VerifyDPoPProof(dpopProof, r.Method, targetHTU, rawToken, now)
			if dpopErr != nil || verifiedDPoP.JKT != intro.Cnf.JKT {
				http.Error(w, `{"error":"dpop_proof_mismatch"}`, http.StatusUnauthorized)
				return
			}
		}

		// Enforce strict tool-level least-privilege scope
		grantedScopes := strings.Fields(intro.Scope)
		if !slices.Contains(grantedScopes, requiredScope) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":          "insufficient_scope",
				"required_scope": requiredScope,
			})
			return
		}

		next(w, r, intro)
	}
}

func (rs *DemoMCPResourceServer) handleReadInvoice(w http.ResponseWriter, _ *http.Request, claims introspectResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tool":              "read_invoice",
		"invoice_id":        "INV-2026-0042",
		"amount_minor":      25000000,
		"currency":          "IDR",
		"executed_for_user": claims.Sub,
		"via_agent_chain":   claims.Act,
	})
}

func (rs *DemoMCPResourceServer) handleTransferPayment(w http.ResponseWriter, _ *http.Request, claims introspectResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"tool":              "transfer_payment",
		"status":            "EXECUTED_WITH_HITL",
		"executed_for_user": claims.Sub,
		"via_agent_chain":   claims.Act,
	})
}

