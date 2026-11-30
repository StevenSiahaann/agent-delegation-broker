package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/examples/mockidp"
	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/application"
	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/infrastructure"
	"github.com/enterprise/agent-delegation-broker/internal/shared/security"
)

func TestOidcBridge_EndToEndPKCEAndMixUpDefenses(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	idp, err := mockidp.Start(nowFn)
	if err != nil {
		t.Fatalf("mockidp.Start: %v", err)
	}
	defer idp.Close()

	ssrfOpts := security.SSRFPolicyOptions{AllowLocalDevHTTP: true}
	client := infrastructure.NewHTTPOidcIdPClient(idp.Server.Client(), nil, ssrfOpts, 5*time.Minute, nowFn)
	stateStore := infrastructure.NewInMemoryAuthStateStore()
	replayCache := infrastructure.NewInMemoryReplayCache(nowFn)
	sessionRepo := infrastructure.NewInMemoryUserSessionRepo()

	handler := application.NewOidcBridgeHandler(client, stateStore, replayCache, sessionRepo, ssrfOpts, nowFn)
	conn := application.OidcConnectionConfig{
		ID:          "idp-oidc-1",
		TenantID:    "019a2f00-0001-7000-8000-000000000001",
		IssuerURL:   idp.IssuerURL,
		ClientID:    "broker-client-1",
		RedirectURI: "https://broker.acme.corp/t/acme/sso/oidc/idp-oidc-1/callback",
	}

	// 2. ACT: Happy Path OIDC PKCE Flow
	initOut, domErr, sysErr := handler.InitiateOidcLogin(context.Background(), conn, []string{"invoices:read"})
	if domErr != nil || sysErr != nil {
		t.Fatalf("InitiateOidcLogin failed: dom=%v sys=%v", domErr, sysErr)
	}

	code, state, iss, err := idp.SimulateUserOIDCLogin(initOut.AuthorizationURL, "usr_alice@acme.corp", "oidc_sid_77", []string{"invoices:read", "reports:summary"})
	if err != nil {
		t.Fatalf("SimulateUserOIDCLogin: %v", err)
	}

	session, domErr, sysErr := handler.CompleteOidcCallback(context.Background(), application.CompleteOidcCallbackInput{
		Connection:  conn,
		Code:        code,
		State:       state,
		CallbackIss: iss,
	})

	// 3. ASSERT: Verified session created
	if domErr != nil || sysErr != nil || session == nil {
		t.Fatalf("CompleteOidcCallback failed: dom=%v sys=%v", domErr, sysErr)
	}
	if session.ExternalSub != "usr_alice@acme.corp" || session.IdPSessionIndex != "oidc_sid_77" || session.Protocol != domain.ProtocolOIDC {
		t.Fatalf("unexpected OIDC session: %+v", session)
	}

	// Attack: Reusing consumed state MUST fail
	_, replayDomErr, _ := handler.CompleteOidcCallback(context.Background(), application.CompleteOidcCallbackInput{
		Connection:  conn,
		Code:        code,
		State:       state,
		CallbackIss: iss,
	})
	if replayDomErr == nil || replayDomErr.Code != "OIDC_INVALID_STATE" {
		t.Fatalf("expected OIDC_INVALID_STATE on state reuse, got %v", replayDomErr)
	}

	// Attack: RFC 9207 OAuth Mix-Up (mismatched callback iss)
	initMixup, _, _ := handler.InitiateOidcLogin(context.Background(), conn, nil)
	code2, state2, _, _ := idp.SimulateUserOIDCLogin(initMixup.AuthorizationURL, "usr_alice@acme.corp", "sid_2", []string{"invoices:read"})
	_, mixupErr, _ := handler.CompleteOidcCallback(context.Background(), application.CompleteOidcCallbackInput{
		Connection:  conn,
		Code:        code2,
		State:       state2,
		CallbackIss: "https://evil-idp.attacker.example",
	})
	if mixupErr == nil || mixupErr.Code != "OIDC_MIXUP_DETECTED" {
		t.Fatalf("expected OIDC_MIXUP_DETECTED for RFC 9207 mismatch, got %v", mixupErr)
	}
}

func TestSamlBridge_EndToEndAndReplayDefense(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	idp, err := mockidp.Start(nowFn)
	if err != nil {
		t.Fatalf("mockidp.Start: %v", err)
	}
	defer idp.Close()

	stateStore := infrastructure.NewInMemoryAuthStateStore()
	replayCache := infrastructure.NewInMemoryReplayCache(nowFn)
	sessionRepo := infrastructure.NewInMemoryUserSessionRepo()
	handler := application.NewSamlBridgeHandler(stateStore, replayCache, sessionRepo, nowFn)

	conn := application.SamlConnectionConfig{
		ID:             "idp-saml-1",
		TenantID:       "019a2f00-0001-7000-8000-000000000001",
		IssuerURL:      idp.IssuerURL,
		SSOURL:         idp.IssuerURL + "/saml/sso",
		SPEntityID:     "https://broker.acme.corp/t/acme/sp",
		ACSURL:         "https://broker.acme.corp/t/acme/sso/saml/idp-saml-1/acs",
		IdPCertificate: idp.SAMLCert,
	}

	// 2. ACT: Initiate SP login -> Mock IdP signs assertion -> Consume ACS
	initOut, err := handler.InitiateSamlLogin(context.Background(), conn, "/dashboard")
	if err != nil {
		t.Fatalf("InitiateSamlLogin: %v", err)
	}

	samlB64, _, err := idp.IssueSignedSAMLResponse(
		initOut.RequestID,
		conn.SPEntityID,
		"usr_bob@acme.corp",
		"saml_idx_42",
		[]string{"invoices:read", "payments:transfer"},
	)
	if err != nil {
		t.Fatalf("IssueSignedSAMLResponse: %v", err)
	}

	session, domErr, sysErr := handler.ConsumeSamlAssertion(context.Background(), application.ConsumeSamlAssertionInput{
		Connection:      conn,
		SAMLResponseB64: samlB64,
		ExpectedReqID:   initOut.RequestID,
	})

	// 3. ASSERT
	if domErr != nil || sysErr != nil || session == nil {
		t.Fatalf("ConsumeSamlAssertion failed: dom=%v sys=%v", domErr, sysErr)
	}
	if session.ExternalSub != "usr_bob@acme.corp" || session.IdPSessionIndex != "saml_idx_42" || session.Protocol != domain.ProtocolSAML2 {
		t.Fatalf("unexpected SAML session: %+v", session)
	}

	// Attack: Even if attacker obtains a fresh SP request state and replays the same Assertion ID, ReplayCache blocks it!
	_ = stateStore.SaveSamlRequest(context.Background(), domain.SamlAuthnRequestState{
		RequestID:       initOut.RequestID,
		TenantID:        conn.TenantID,
		IdPConnectionID: conn.ID,
		ExpectedIssuer:  conn.IssuerURL,
		ExpiresAt:       fixedNow.Add(5 * time.Minute),
	})
	_, replayErr, _ := handler.ConsumeSamlAssertion(context.Background(), application.ConsumeSamlAssertionInput{
		Connection:      conn,
		SAMLResponseB64: samlB64,
		ExpectedReqID:   initOut.RequestID,
	})
	if replayErr == nil || replayErr.Code != "REPLAY_DETECTED" {
		t.Fatalf("expected REPLAY_DETECTED on replayed SAML Assertion ID, got %v", replayErr)
	}
}

func TestCircuitBreakerAndJitteredTTL(t *testing.T) {
	// 1. ARRANGE
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	cb := infrastructure.NewCircuitBreaker(2, 30*time.Second, func() time.Time { return now })

	// 2. ACT: 2 consecutive failures trip breaker to OPEN
	_ = cb.Execute(func() error { return errors.New("upstream 502") })
	_ = cb.Execute(func() error { return errors.New("upstream 502") })
	fastFailErr := cb.Execute(func() error { return nil })

	// Advance past reset timeout -> HALF_OPEN probe succeeds -> CLOSED
	now = now.Add(31 * time.Second)
	recoverErr := cb.Execute(func() error { return nil })

	jittered := infrastructure.ComputeJitteredTTL(300 * time.Second)

	// 3. ASSERT
	if !errors.Is(fastFailErr, infrastructure.ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen while OPEN, got %v", fastFailErr)
	}
	if recoverErr != nil || cb.State() != infrastructure.CircuitClosed {
		t.Fatalf("expected breaker to recover to CLOSED, state=%s err=%v", cb.State(), recoverErr)
	}
	if jittered < 330*time.Second || jittered > 360*time.Second {
		t.Fatalf("expected jittered TTL in [330s, 360s], got %v", jittered)
	}
}

