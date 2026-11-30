package httpserver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/examples/demoresource"
	"github.com/enterprise/agent-delegation-broker/examples/mockidp"
	"github.com/enterprise/agent-delegation-broker/internal/infrastructure/httpserver"
	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	delegationapp "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/application"
	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	delinfra "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/infrastructure"
	idapp "github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/application"
	idinfra "github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/infrastructure"
	revocationapp "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/application"
	revdomain "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/domain"
	revinfra "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/infrastructure"
	"github.com/enterprise/agent-delegation-broker/internal/shared/security"
)

type repoSessionAdapter struct {
	repo *idinfra.InMemoryUserSessionRepo
}

func (a repoSessionAdapter) GetSessionSnapshot(ctx context.Context, tenantID, sessionID string, now time.Time) (*delegationapp.SessionSnapshot, error) {
	sess, err := a.repo.FindByID(ctx, tenantID, sessionID)
	if err != nil || sess == nil {
		return nil, err
	}
	return &delegationapp.SessionSnapshot{
		SessionID:     sess.ID,
		TenantID:      sess.TenantID,
		ExternalSub:   sess.ExternalSub,
		GrantedScopes: sess.GrantedScopes,
		Active:        sess.IsActive(now),
		ExpiresAt:     sess.ExpiresAt,
	}, nil
}

func TestE2E_FullSSOTokenExchangeMCPToolAndInstantSSFRevocation(t *testing.T) {
	// 1. ARRANGE: Boot 3 real HTTP servers: MockEnterpriseIdP + BrokerHTTPServer + DemoMCPResourceServer
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	mockIdP, err := mockidp.Start(nowFn)
	if err != nil {
		t.Fatalf("mockidp.Start: %v", err)
	}
	defer mockIdP.Close()

	tenantID := "019a2f00-0001-7000-8000-000000000001"
	audience := "urn:mcp:finance-tools"

	delStore := delinfra.NewInMemoryDelegationStore()
	delStore.PutTenant(delegationapp.TenantPolicySnapshot{
		TenantID:        tenantID,
		Slug:            "acme",
		RevocationEpoch: 1,
		AllowedScopes:   []string{"invoices:read", "reports:summary", "payments:transfer"},
		HighRiskScopes:  []string{"payments:transfer"},
		Active:          true,
	})

	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	dpopPub, dpopPriv, _ := ed25519.GenerateKey(rand.Reader)
	attackerDPoPPub, attackerDPoPPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = dpopPub
	_ = attackerDPoPPub

	delStore.RegisterAgent(agentdomain.AgentIdentity{
		ID:               "agent-1",
		TenantID:         tenantID,
		ClientID:         "finance-copilot",
		DisplayName:      "Finance Copilot",
		PublicKey:        agentPub,
		MaxAllowedScopes: []string{"invoices:read", "reports:summary", "payments:transfer"},
		AllowedAudiences: []string{audience},
		RequireDPoP:      true,
		Status:           agentdomain.AgentStatusActive,
	})

	rsPub, rsPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsRegistry := revinfra.NewInMemoryResourceServerRegistry()
	rsRegistry.Register(agentdomain.ResourceServer{
		ID: "rs-1", TenantID: tenantID, ClientID: "mcp-finance-gw", AudienceURI: audience, PublicKey: rsPub, Status: "ACTIVE",
	})

	sessionRepo := idinfra.NewInMemoryUserSessionRepo()
	stateStore := idinfra.NewInMemoryAuthStateStore()
	replayCache := idinfra.NewInMemoryReplayCache(nowFn)
	hitlRepo := delinfra.NewInMemoryHitlRepo()
	fastCache := revinfra.NewInMemoryRevocationBackend(revinfra.ErrFastCacheUnavailable, nowFn)
	authoritative := revinfra.NewInMemoryRevocationBackend(revinfra.ErrAuthoritativeStoreUnavailable, nowFn)
	inbox := revinfra.NewInMemoryInboxStore()
	outbox := revinfra.NewInMemoryOutboxStore()

	revSvc := revocationapp.NewRevocationService(fastCache, authoritative, rsRegistry, delStore, replayCache, inbox, outbox, delStore, nowFn)
	delSvc := delegationapp.NewDelegationBrokerService(
		delStore, repoSessionAdapter{repo: sessionRepo}, delStore, delStore, hitlRepo, delStore, delStore, revSvc, replayCache, delStore, nowFn,
	)

	// Start Broker HTTP Server (assign IssuerBaseURL dynamically once httptest URL is known)
	tenantRoutes := map[string]httpserver.TenantRouteConfig{
		"acme": {
			TenantID:          tenantID,
			Slug:              "acme",
			SsfIssuer:         mockIdP.IssuerURL,
			SsfTransmitterKey: map[string]ed25519.PublicKey{mockIdP.OIDCKid: mockIdP.OIDCPubKey},
			ScimWebhookSecret: "scim-e2e-secret",
		},
	}

	var brokerTS *httptest.Server
	brokerSrv := httpserver.NewBrokerServer(httpserver.BrokerServerDeps{
		BaseURL:         "",
		EnableSwaggerUI: true,
		TenantsBySlug:   tenantRoutes,
		DelegationSvc:   delSvc,
		RevocationSvc:   revSvc,
		DelegationStore: delStore,
		NowFn:           nowFn,
	})
	brokerTS = httptest.NewServer(brokerSrv.Handler())
	defer brokerTS.Close()

	// Bind per-tenant issuer URL & signing key ring to actual test server URL
	tenantIssuer := brokerTS.URL + "/t/acme"
	cfg := tenantRoutes["acme"]
	cfg.IssuerBaseURL = tenantIssuer
	tenantRoutes["acme"] = cfg

	ring := delegationdomain.NewTenantSigningKeyRing(tenantID, tenantIssuer)
	if _, err := ring.GenerateAndActivateKey(fixedNow); err != nil {
		t.Fatalf("GenerateAndActivateKey: %v", err)
	}
	delStore.PutKeyRing(tenantID, ring)

	// Start Demo MCP Protected Resource Server (RFC 9728)
	mcpSrv := demoresource.Start(demoresource.MCPConfig{
		AudienceURI:          audience,
		ResourceServerClient: "mcp-finance-gw",
		RSPrivateKey:         rsPriv,
		BrokerIssuerURL:      tenantIssuer,
		BrokerIntrospectURL:  tenantIssuer + "/oauth/introspect",
		HTTPClient:           brokerTS.Client(),
		NowFn:                nowFn,
	})
	defer mcpSrv.Close()

	httpClient := brokerTS.Client()

	// 2. ACT & 3. ASSERT

	// Step 1: Unauthenticated MCP tool call -> 401 with RFC 9728 WWW-Authenticate -> fetch metadata!
	unauthResp, err := httpClient.Post(mcpSrv.Server.URL+"/mcp/tools/read_invoice", "application/json", nil)
	if err != nil {
		t.Fatalf("unauthenticated MCP call failed: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("expected 401 with RFC 9728 WWW-Authenticate, got status=%d hdr=%s", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}

	metaResp, _ := httpClient.Get(mcpSrv.Server.URL + "/.well-known/oauth-protected-resource")
	var metaBody map[string]any
	_ = json.NewDecoder(metaResp.Body).Decode(&metaBody)
	_ = metaResp.Body.Close()
	if metaBody["resource"] != audience {
		t.Fatalf("RFC 9728 metadata resource mismatch: %+v", metaBody)
	}

	// Verify OpenAPI 3.1 + /livez + security headers + X-Trace-Id
	oaResp, _ := httpClient.Get(brokerTS.URL + "/api/openapi.json")
	var oaSpec map[string]any
	_ = json.NewDecoder(oaResp.Body).Decode(&oaSpec)
	_ = oaResp.Body.Close()
	if oaResp.StatusCode != 200 || oaSpec["openapi"] != "3.1.0" || oaResp.Header.Get("X-Trace-Id") == "" || oaResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("OpenAPI 3.1 or security/trace headers failed")
	}

	// Step 2: Enterprise User Alice logs in via Mock OIDC IdP (PKCE + RFC 9207)
	ssrfOpts := security.SSRFPolicyOptions{AllowLocalDevHTTP: true}
	oidcClient := idinfra.NewHTTPOidcIdPClient(mockIdP.Server.Client(), nil, ssrfOpts, 5*time.Minute, nowFn)
	oidcHandler := idapp.NewOidcBridgeHandler(oidcClient, stateStore, replayCache, sessionRepo, ssrfOpts, nowFn)
	oidcConn := idapp.OidcConnectionConfig{
		ID: "idp-okta", TenantID: tenantID, IssuerURL: mockIdP.IssuerURL, ClientID: "broker-app", RedirectURI: brokerTS.URL + "/t/acme/sso/oidc/callback",
	}
	initOut, _, _ := oidcHandler.InitiateOidcLogin(context.Background(), oidcConn, []string{"invoices:read"})
	code, state, iss, _ := mockIdP.SimulateUserOIDCLogin(initOut.AuthorizationURL, "usr_alice@acme.corp", "idp_sess_alice_99", []string{"invoices:read", "payments:transfer"})
	aliceSession, domErr, sysErr := oidcHandler.CompleteOidcCallback(context.Background(), idapp.CompleteOidcCallbackInput{
		Connection: oidcConn, Code: code, State: state, CallbackIss: iss,
	})
	if domErr != nil || sysErr != nil || aliceSession == nil {
		t.Fatalf("OIDC login failed: dom=%v sys=%v", domErr, sysErr)
	}

	// Step 3: Alice creates a Delegation Grant over HTTP with Idempotency-Key (and tests Idempotent-Replayed!)
	grantPayload := []byte(`{"user_session_id":"` + aliceSession.ID + `","agent_client_id":"finance-copilot","target_audience":"urn:mcp:finance-tools","delegated_scopes":["invoices:read","payments:transfer"],"duration_seconds":3600}`)
	reqGrant, _ := http.NewRequest(http.MethodPost, brokerTS.URL+"/api/v1/tenants/acme/delegations", bytes.NewReader(grantPayload))
	reqGrant.Header.Set("Content-Type", "application/json")
	reqGrant.Header.Set("Idempotency-Key", "019a2f99-1111-7000-8000-000000000001")
	grantResp, _ := httpClient.Do(reqGrant)
	var grantEnv struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.NewDecoder(grantResp.Body).Decode(&grantEnv)
	_ = grantResp.Body.Close()
	if grantResp.StatusCode != http.StatusCreated || grantEnv.Data.ID == "" {
		t.Fatalf("expected 201 Created grant, got status=%d id=%s", grantResp.StatusCode, grantEnv.Data.ID)
	}

	// Retry same Idempotency-Key -> MUST replay with Idempotent-Replayed: true
	reqGrantRetry, _ := http.NewRequest(http.MethodPost, brokerTS.URL+"/api/v1/tenants/acme/delegations", bytes.NewReader(grantPayload))
	reqGrantRetry.Header.Set("Content-Type", "application/json")
	reqGrantRetry.Header.Set("Idempotency-Key", "019a2f99-1111-7000-8000-000000000001")
	retryResp, _ := httpClient.Do(reqGrantRetry)
	_ = retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusCreated || retryResp.Header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("expected Idempotent-Replayed: true, got status=%d hdr=%s", retryResp.StatusCode, retryResp.Header.Get("Idempotent-Replayed"))
	}

	// Step 4: Agent exchanges grant for a 5-min DPoP-bound Ed25519 JWT via POST /t/acme/oauth/token
	tokenEndpoint := tenantIssuer + "/oauth/token"
	agentAssert, _, _ := agentdomain.SignClientAssertion("finance-copilot", tokenEndpoint, agentPriv, fixedNow)
	tokenDPoP, _, _ := agentdomain.SignDPoPProof("POST", tokenEndpoint, "", dpopPriv, fixedNow)

	exchangeBody, _ := json.Marshal(map[string]any{
		"grant_type":            delegationapp.GrantTypeTokenExchange,
		"client_id":             "finance-copilot",
		"client_assertion":      agentAssert,
		"delegation_grant_id":   grantEnv.Data.ID,
		"resource":              audience,
		"scopes":                []string{"invoices:read"},
		"requested_ttl_seconds": 300,
	})
	reqEx, _ := http.NewRequest(http.MethodPost, tokenEndpoint, bytes.NewReader(exchangeBody))
	reqEx.Header.Set("Content-Type", "application/json")
	reqEx.Header.Set("DPoP", tokenDPoP)
	exResp, _ := httpClient.Do(reqEx)
	var exOut delegationapp.ExchangeTokenOutput
	_ = json.NewDecoder(exResp.Body).Decode(&exOut)
	_ = exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK || exOut.TokenType != "DPoP" || exOut.ExpiresIn != 300 {
		t.Fatalf("expected 200 DPoP 300s JWT, got status=%d out=%+v", exResp.StatusCode, exOut)
	}

	// Step 5: Legitimate Agent invokes MCP tool `read_invoice` with DPoP proof -> 200 OK with full attribution!
	readURL := mcpSrv.Server.URL + "/mcp/tools/read_invoice"
	toolDPoP, _, _ := agentdomain.SignDPoPProof("POST", readURL, exOut.AccessToken, dpopPriv, fixedNow)
	reqTool, _ := http.NewRequest(http.MethodPost, readURL, nil)
	reqTool.Header.Set("Authorization", "DPoP "+exOut.AccessToken)
	reqTool.Header.Set("DPoP", toolDPoP)
	toolResp, _ := httpClient.Do(reqTool)
	var toolBody map[string]any
	_ = json.NewDecoder(toolResp.Body).Decode(&toolBody)
	_ = toolResp.Body.Close()
	if toolResp.StatusCode != http.StatusOK || toolBody["executed_for_user"] != "usr_alice@acme.corp" {
		t.Fatalf("expected 200 OK from MCP tool, got status=%d body=%+v", toolResp.StatusCode, toolBody)
	}

	// Red-Team A: Stolen JWT replayed with attacker's DPoP key -> MUST FAIL 401!
	stolenDPoP, _, _ := agentdomain.SignDPoPProof("POST", readURL, exOut.AccessToken, attackerDPoPPriv, fixedNow)
	reqStolen, _ := http.NewRequest(http.MethodPost, readURL, nil)
	reqStolen.Header.Set("Authorization", "DPoP "+exOut.AccessToken)
	reqStolen.Header.Set("DPoP", stolenDPoP)
	stolenResp, _ := httpClient.Do(reqStolen)
	_ = stolenResp.Body.Close()
	if stolenResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("RED-TEAM FAIL: stolen DPoP JWT with wrong key MUST return 401, got %d", stolenResp.StatusCode)
	}

	// Red-Team B: Agent tries HIGH_RISK tool `transfer_payment` using read-only JWT -> MUST FAIL 403!
	payURL := mcpSrv.Server.URL + "/mcp/tools/transfer_payment"
	payDPoP, _, _ := agentdomain.SignDPoPProof("POST", payURL, exOut.AccessToken, dpopPriv, fixedNow)
	reqPay, _ := http.NewRequest(http.MethodPost, payURL, nil)
	reqPay.Header.Set("Authorization", "DPoP "+exOut.AccessToken)
	reqPay.Header.Set("DPoP", payDPoP)
	payResp, _ := httpClient.Do(reqPay)
	_ = payResp.Body.Close()
	if payResp.StatusCode != http.StatusForbidden {
		t.Fatalf("RED-TEAM FAIL: read-only JWT calling transfer_payment MUST return 403, got %d", payResp.StatusCode)
	}

	// Red-Team C: Mock IdP pushes OpenID SSF/CAEP 1.0 `session-revoked` SET -> Agent's valid JWT IMMEDIATELY blocked (401)!
	setHdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "secevent+jwt", "kid": mockIdP.OIDCKid})
	setClaims, _ := json.Marshal(map[string]any{
		"iss": mockIdP.IssuerURL,
		"aud": tenantIssuer,
		"jti": "set-e2e-revoke-1",
		"iat": fixedNow.Unix(),
		"events": map[string]any{
			revdomain.EventTypeCaepSessionRevoke: map[string]any{
				"subject": map[string]any{"format": "opaque", "sid": aliceSession.ID},
			},
		},
	})
	setInput := base64.RawURLEncoding.EncodeToString(setHdr) + "." + base64.RawURLEncoding.EncodeToString(setClaims)
	setSig := ed25519.Sign(mockIdP.OIDCPrivKey, []byte(setInput))
	signedSET := setInput + "." + base64.RawURLEncoding.EncodeToString(setSig)

	ssfResp, _ := httpClient.Post(tenantIssuer+"/ssf/events", "application/secevent+jwt", strings.NewReader(signedSET))
	_ = ssfResp.Body.Close()
	if ssfResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for SSF/CAEP SET, got %d", ssfResp.StatusCode)
	}

	// Agent retries `read_invoice` with same fresh JWT + valid DPoP -> MUST IMMEDIATELY RETURN 401!
	retryToolDPoP, _, _ := agentdomain.SignDPoPProof("POST", readURL, exOut.AccessToken, dpopPriv, fixedNow)
	reqAfterRevoke, _ := http.NewRequest(http.MethodPost, readURL, nil)
	reqAfterRevoke.Header.Set("Authorization", "DPoP "+exOut.AccessToken)
	reqAfterRevoke.Header.Set("DPoP", retryToolDPoP)
	afterRevResp, _ := httpClient.Do(reqAfterRevoke)
	_ = afterRevResp.Body.Close()
	if afterRevResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("RED-TEAM FAIL: revoked session JWT MUST immediately return 401 on MCP tool, got %d", afterRevResp.StatusCode)
	}

	// Verify immutable audit log endpoint returns populated forensic trail
	auditResp, _ := httpClient.Get(brokerTS.URL + "/api/v1/tenants/acme/audit-logs?limit=10")
	var auditEnv struct {
		Data []map[string]any `json:"data"`
		Meta map[string]any   `json:"meta"`
	}
	_ = json.NewDecoder(auditResp.Body).Decode(&auditEnv)
	_ = auditResp.Body.Close()
	if auditResp.StatusCode != http.StatusOK || len(auditEnv.Data) < 3 || auditEnv.Meta["trace_id"] == "" {
		t.Fatalf("expected forensic audit logs with trace_id meta, got status=%d count=%d", auditResp.StatusCode, len(auditEnv.Data))
	}
}

