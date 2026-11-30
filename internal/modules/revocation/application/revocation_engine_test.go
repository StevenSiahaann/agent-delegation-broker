package application_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	delinfra "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/infrastructure"
	idinfra "github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/infrastructure"
	"github.com/enterprise/agent-delegation-broker/internal/modules/revocation/application"
	"github.com/enterprise/agent-delegation-broker/internal/modules/revocation/domain"
	revinfra "github.com/enterprise/agent-delegation-broker/internal/modules/revocation/infrastructure"
)

func signEventJWT(t *testing.T, priv ed25519.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestRevocationEngine_IntrospectionBCLCaepScimKillSwitchChaosAndDLQ(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	tenantID := "019a2f00-0001-7000-8000-000000000001"
	issuerURI := "https://broker.acme.corp/t/acme"
	introspectURL := issuerURI + "/oauth/introspect"

	delStore := delinfra.NewInMemoryDelegationStore()
	keyRing := delegationdomain.NewTenantSigningKeyRing(tenantID, issuerURI)
	_, _ = keyRing.GenerateAndActivateKey(fixedNow)
	delStore.PutKeyRing(tenantID, keyRing)

	fastCache := revinfra.NewInMemoryRevocationBackend(revinfra.ErrFastCacheUnavailable, nowFn)
	authoritative := revinfra.NewInMemoryRevocationBackend(revinfra.ErrAuthoritativeStoreUnavailable, nowFn)
	rsRegistry := revinfra.NewInMemoryResourceServerRegistry()
	inbox := revinfra.NewInMemoryInboxStore()
	outbox := revinfra.NewInMemoryOutboxStore()
	replayCache := idinfra.NewInMemoryReplayCache(nowFn)

	// Register 2 Resource Servers (Finance vs HR) to verify anti-oracle audience binding
	finPub, finPriv, _ := ed25519.GenerateKey(rand.Reader)
	hrPub, hrPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsRegistry.Register(agentdomain.ResourceServer{
		ID: "rs-fin", TenantID: tenantID, ClientID: "rs-finance", AudienceURI: "urn:mcp:finance-tools", PublicKey: finPub, Status: "ACTIVE",
	})
	rsRegistry.Register(agentdomain.ResourceServer{
		ID: "rs-hr", TenantID: tenantID, ClientID: "rs-hr", AudienceURI: "urn:mcp:hr-tools", PublicKey: hrPub, Status: "ACTIVE",
	})

	// Mock Enterprise IdP Ed25519 signing key for BCL & SSF/CAEP SET
	idpPub, idpPriv, _ := ed25519.GenerateKey(rand.Reader)
	idpJWKS := map[string]ed25519.PublicKey{"idp-kid-1": idpPub}

	svc := application.NewRevocationService(fastCache, authoritative, rsRegistry, delStore, replayCache, inbox, outbox, delStore, nowFn)

	// Mint 3 fresh 5-minute JWTs for different users/sessions
	tokAlice, _ := keyRing.SignDelegationToken(delegationdomain.SignDelegationJWTInput{
		SubjectSub: "usr_alice@acme.corp", Audience: "urn:mcp:finance-tools", TenantID: tenantID,
		UserSessionID: "sid-alice-1", DelegationGrantID: "grant-alice-1", TenantRevocationEpoch: 1,
		Scopes: []string{"invoices:read"}, ActorChain: delegationdomain.ActorClaimNode{Sub: "agent:copilot", ClientID: "copilot", DelegationDepth: 1},
		IssuedAt: fixedNow, ExpiresAt: fixedNow.Add(300 * time.Second),
	})
	tokBob, _ := keyRing.SignDelegationToken(delegationdomain.SignDelegationJWTInput{
		SubjectSub: "usr_bob@acme.corp", Audience: "urn:mcp:finance-tools", TenantID: tenantID,
		UserSessionID: "sid-bob-1", DelegationGrantID: "grant-bob-1", TenantRevocationEpoch: 1,
		Scopes: []string{"invoices:read"}, ActorChain: delegationdomain.ActorClaimNode{Sub: "agent:copilot", ClientID: "copilot", DelegationDepth: 1},
		IssuedAt: fixedNow, ExpiresAt: fixedNow.Add(300 * time.Second),
	})
	tokCarol, _ := keyRing.SignDelegationToken(delegationdomain.SignDelegationJWTInput{
		SubjectSub: "usr_carol@acme.corp", Audience: "urn:mcp:finance-tools", TenantID: tenantID,
		UserSessionID: "sid-carol-1", DelegationGrantID: "grant-carol-1", TenantRevocationEpoch: 1,
		Scopes: []string{"invoices:read"}, ActorChain: delegationdomain.ActorClaimNode{Sub: "agent:copilot", ClientID: "copilot", DelegationDepth: 1},
		IssuedAt: fixedNow, ExpiresAt: fixedNow.Add(300 * time.Second),
	})

	introspectAs := func(rsClient string, rsPriv ed25519.PrivateKey, jwt string) (*application.IntrospectOutput, error) {
		assert, _, _ := agentdomain.SignClientAssertion(rsClient, introspectURL, rsPriv, fixedNow)
		out, domErr, sysErr := svc.IntrospectToken(context.Background(), application.IntrospectInput{
			TenantID: tenantID, IntrospectEndpointURL: introspectURL, ResourceServerClient: rsClient, ClientAssertion: assert, Token: jwt,
		})
		if domErr != nil {
			return nil, domErr
		}
		return out, sysErr
	}

	// 2. ACT & 3. ASSERT — Test 1: Legitimate RS introspects valid token; wrong RS gets active=false (anti-oracle)
	outAlice, err := introspectAs("rs-finance", finPriv, tokAlice.Token)
	if err != nil || !outAlice.Active || outAlice.Sub != "usr_alice@acme.corp" {
		t.Fatalf("expected active token for rs-finance, got %+v err=%v", outAlice, err)
	}
	outCrossAud, err := introspectAs("rs-hr", hrPriv, tokAlice.Token)
	if err != nil || outCrossAud.Active {
		t.Fatalf("rs-hr MUST NOT introspect token minted for rs-finance, got %+v", outCrossAud)
	}

	// Test 2: OIDC Back-Channel Logout revokes Alice's session instantly (and rejects logout_token with nonce!)
	badLogoutWithNonce := signEventJWT(t, idpPriv, map[string]any{"alg": "EdDSA", "kid": "idp-kid-1"}, map[string]any{
		"iss": "https://idp.acme.corp", "aud": "broker-client-1", "sid": "sid-alice-1", "jti": "bcl-bad", "iat": fixedNow.Unix(),
		"nonce": "forbidden-nonce", "events": map[string]any{domain.EventTypeBackChannelLogout: map[string]any{}},
	})
	if _, domErr, _ := svc.HandleOidcBackChannelLogout(context.Background(), tenantID, "https://idp.acme.corp", "broker-client-1", badLogoutWithNonce, idpJWKS); domErr == nil {
		t.Fatalf("logout_token containing nonce MUST be rejected per OIDC BCL 1.0")
	}

	validBCL := signEventJWT(t, idpPriv, map[string]any{"alg": "EdDSA", "kid": "idp-kid-1"}, map[string]any{
		"iss": "https://idp.acme.corp", "aud": "broker-client-1", "sid": "sid-alice-1", "jti": "bcl-001", "iat": fixedNow.Unix(),
		"events": map[string]any{domain.EventTypeBackChannelLogout: map[string]any{}},
	})
	bclRes, domErr, sysErr := svc.HandleOidcBackChannelLogout(context.Background(), tenantID, "https://idp.acme.corp", "broker-client-1", validBCL, idpJWKS)
	if domErr != nil || sysErr != nil || !bclRes.Processed {
		t.Fatalf("valid BCL failed: res=%+v dom=%v sys=%v", bclRes, domErr, sysErr)
	}
	outAliceRevoked, _ := introspectAs("rs-finance", finPriv, tokAlice.Token)
	if outAliceRevoked.Active || outAliceRevoked.RevocationReason != "SESSION_REVOKED" {
		t.Fatalf("Alice's token MUST be SESSION_REVOKED after BCL, got %+v", outAliceRevoked)
	}

	// Test 3: OpenID SSF 1.0 / CAEP 1.0 Security Event Token (RFC 8417) + Transactional Inbox Deduplication
	validCAEP := signEventJWT(t, idpPriv, map[string]any{"alg": "EdDSA", "typ": "secevent+jwt", "kid": "idp-kid-1"}, map[string]any{
		"iss": "https://idp.acme.corp", "aud": issuerURI, "jti": "set-caep-001", "iat": fixedNow.Unix(),
		"events": map[string]any{
			domain.EventTypeCaepSessionRevoke: map[string]any{
				"subject": map[string]any{"format": "opaque", "sid": "sid-bob-1"},
			},
		},
	})
	caepRes1, domErr, sysErr := svc.HandleSsfCaepEvent(context.Background(), tenantID, "https://idp.acme.corp", issuerURI, validCAEP, idpJWKS)
	caepRes2, _, _ := svc.HandleSsfCaepEvent(context.Background(), tenantID, "https://idp.acme.corp", issuerURI, validCAEP, idpJWKS)
	if domErr != nil || sysErr != nil || !caepRes1.Processed || !caepRes2.IdempotentDuplicate {
		t.Fatalf("CAEP SET + inbox deduplication failed: r1=%+v r2=%+v dom=%v sys=%v", caepRes1, caepRes2, domErr, sysErr)
	}
	outBobRevoked, _ := introspectAs("rs-finance", finPriv, tokBob.Token)
	if outBobRevoked.Active || outBobRevoked.RevocationReason != "SESSION_REVOKED" {
		t.Fatalf("Bob's token MUST be revoked after CAEP SET, got %+v", outBobRevoked)
	}

	// Test 4: Signed HMAC-SHA256 SCIM Offboarding Webhook + 5-min Replay Protection
	webhookSecret := "scim-hmac-secret-test-only"
	rawBody := []byte(`{"event_id":"scim-evt-99","event_type":"user.deprovisioned","subject_sub":"usr_dave@acme.corp"}`)
	staleSig := domain.ComputeWebhookSignature(webhookSecret, fixedNow.Add(-10*time.Minute).Unix(), rawBody)
	if _, staleErr, _ := svc.HandleSignedScimWebhook(context.Background(), tenantID, "okta-scim", webhookSecret, fixedNow.Add(-10*time.Minute).Unix(), staleSig, rawBody); staleErr == nil || staleErr.Code != "WEBHOOK_TIMESTAMP_EXPIRED" {
		t.Fatalf("stale webhook > 300s MUST be rejected, got %v", staleErr)
	}
	validSig := domain.ComputeWebhookSignature(webhookSecret, fixedNow.Unix(), rawBody)
	scimRes, domErr, sysErr := svc.HandleSignedScimWebhook(context.Background(), tenantID, "okta-scim", webhookSecret, fixedNow.Unix(), validSig, rawBody)
	if domErr != nil || sysErr != nil || !scimRes.Processed {
		t.Fatalf("valid SCIM webhook failed: res=%+v dom=%v sys=%v", scimRes, domErr, sysErr)
	}

	// Test 5: CHAOS TEST — Redis Outage MUST Fail-Closed via PostgreSQL Authoritative Fallback!
	fastCache.SetSimulatedOutage(true)
	outAliceDuringRedisDown, err := introspectAs("rs-finance", finPriv, tokAlice.Token)
	if err != nil || outAliceDuringRedisDown.Active || outAliceDuringRedisDown.RevocationReason != "SESSION_REVOKED" {
		t.Fatalf("FAIL-CLOSED VIOLATION: revoked token MUST stay revoked during Redis outage via PG fallback, got %+v err=%v", outAliceDuringRedisDown, err)
	}
	outCarolDuringRedisDown, err := introspectAs("rs-finance", finPriv, tokCarol.Token)
	if err != nil || !outCarolDuringRedisDown.Active {
		t.Fatalf("valid Carol token should stay active via PG fallback during Redis outage, got %+v err=%v", outCarolDuringRedisDown, err)
	}

	// Both Redis AND PostgreSQL down -> MUST fail with error (503), NEVER fail-open!
	authoritative.SetSimulatedOutage(true)
	if _, dualOutageErr := introspectAs("rs-finance", finPriv, tokCarol.Token); dualOutageErr == nil {
		t.Fatalf("FAIL-CLOSED VIOLATION: dual Redis+PG outage MUST return error, never active=true")
	}
	authoritative.SetSimulatedOutage(false)
	fastCache.SetSimulatedOutage(false)

	// Test 6: Tenant Emergency Kill-Switch invalidates Carol's active token across the entire tenant!
	newEpoch, err := svc.TriggerTenantEmergencyKillSwitch(context.Background(), tenantID, "admin@acme.corp", "ACTIVE_INCIDENT_CONTAINMENT")
	if err != nil || newEpoch != 2 {
		t.Fatalf("expected tenant epoch 2, got %d err=%v", newEpoch, err)
	}
	outCarolKilled, _ := introspectAs("rs-finance", finPriv, tokCarol.Token)
	if outCarolKilled.Active || outCarolKilled.RevocationReason != "TENANT_KILL_SWITCH" {
		t.Fatalf("Carol's token MUST be TENANT_KILL_SWITCH after kill-switch, got %+v", outCarolKilled)
	}

	// Test 7: Outbox CloudEvents 1.0 Delivery & DLQ Quarantine after max retries
	for i := 0; i < 3; i++ {
		svc.ProcessOutboxBatch(context.Background(), 3, func(_ context.Context, _ domain.CloudEvent) error {
			return errors.New("downstream webhook 503")
		})
	}
	if len(outbox.DLQ()) == 0 {
		t.Fatalf("expected exhausted outbox events to be quarantined in DLQ")
	}
}

