package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
)

func TestTenantSigningKeyRing_SignVerifyRotationAndConcurrency(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	tenantID := "019a2f00-0001-7000-8000-000000000001"
	issuer := "https://broker.enterprise.local/t/acme"
	ring := domain.NewTenantSigningKeyRing(tenantID, issuer)

	// Empty ring must fail cleanly
	_, noKeyErr := ring.SignDelegationToken(domain.SignDelegationJWTInput{
		SubjectSub: "usr_alice",
		Audience:   "urn:mcp:finance-tools",
		IssuedAt:   fixedNow,
		ExpiresAt:  fixedNow.Add(5 * time.Minute),
	})
	if noKeyErr == nil || noKeyErr.Code != "NO_ACTIVE_SIGNING_KEY" {
		t.Fatalf("expected NO_ACTIVE_SIGNING_KEY, got %v", noKeyErr)
	}

	key1, err := ring.GenerateAndActivateKey(fixedNow)
	if err != nil {
		t.Fatalf("GenerateAndActivateKey key1: %v", err)
	}

	dpopPub, _, _ := ed25519.GenerateKey(rand.Reader)
	dpopJKT := domain.ComputeEd25519Thumbprint(dpopPub)

	// 2. ACT: Sign with key1
	signed, signErr := ring.SignDelegationToken(domain.SignDelegationJWTInput{
		SubjectSub:            "usr_alice@acme.corp",
		Audience:              "urn:mcp:finance-tools",
		TenantID:              tenantID,
		UserSessionID:         "019a2f40-1122-7333-8444-555555555555",
		DelegationGrantID:     "019a2f45-aaaa-7bbb-8ccc-dddddddddddd",
		TenantRevocationEpoch: 4,
		Scopes:                []string{"invoices:read", "reports:summary"},
		ActorChain: domain.ActorClaimNode{
			Sub:             "agent:finance-copilot",
			ClientID:        "finance-copilot",
			DelegationDepth: 1,
		},
		IssuedAt:  fixedNow,
		ExpiresAt: fixedNow.Add(300 * time.Second),
		DPoPJKT:   dpopJKT,
	})
	if signErr != nil {
		t.Fatalf("SignDelegationToken: %v", signErr)
	}

	// Verify under concurrent goroutines (exercises sync.RWMutex under `go test -race`)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claims, vErr := ring.VerifyDelegationToken(signed.Token, "urn:mcp:finance-tools", fixedNow.Add(60*time.Second))
			if vErr != nil || claims.Sub != "usr_alice@acme.corp" || claims.Cnf == nil || claims.Cnf.JKT != dpopJKT {
				t.Errorf("concurrent verify failed: claims=%+v err=%v", claims, vErr)
			}
		}()
	}
	wg.Wait()

	// Rotate to key2 -> key1 enters VERIFY_ONLY (both in JWKS, token1 still valid)
	key2, err := ring.GenerateAndActivateKey(fixedNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("GenerateAndActivateKey key2: %v", err)
	}
	jwksDuringGrace := ring.ExportJWKS()
	_, validDuringGraceErr := ring.VerifyDelegationToken(signed.Token, "urn:mcp:finance-tools", fixedNow.Add(2*time.Minute))

	// Retire key1 -> JWKS drops key1, token1 immediately rejected
	retireErr := ring.RetireKey(key1.Kid, fixedNow.Add(3*time.Minute))
	jwksAfterRetire := ring.ExportJWKS()
	_, afterRetireErr := ring.VerifyDelegationToken(signed.Token, "urn:mcp:finance-tools", fixedNow.Add(3*time.Minute))

	// 3. ASSERT
	if key2.Kid == key1.Kid || len(jwksDuringGrace.Keys) != 2 || validDuringGraceErr != nil {
		t.Fatalf("rotation grace period failed: keys=%d err=%v", len(jwksDuringGrace.Keys), validDuringGraceErr)
	}
	if retireErr != nil || len(jwksAfterRetire.Keys) != 1 || jwksAfterRetire.Keys[0].Kid != key2.Kid || afterRetireErr == nil {
		t.Fatalf("key retirement failed: retireErr=%v jwks=%+v afterRetireErr=%v", retireErr, jwksAfterRetire, afterRetireErr)
	}
}

func TestTenantSigningKeyRing_RejectsAlgNoneWrongAudExpiryAndExcessTTL(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	ring := domain.NewTenantSigningKeyRing("tenant-1", "https://broker.enterprise.local/t/acme")
	_, _ = ring.GenerateAndActivateKey(fixedNow)

	forgedHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`))
	forgedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://broker.enterprise.local/t/acme","sub":"admin","aud":"urn:mcp:finance-tools"}`))
	algNoneToken := forgedHeader + "." + forgedPayload + ".fake"

	validSigned, _ := ring.SignDelegationToken(domain.SignDelegationJWTInput{
		SubjectSub: "usr_alice",
		Audience:   "urn:mcp:finance-tools",
		Scopes:     []string{"invoices:read"},
		ActorChain: domain.ActorClaimNode{Sub: "agent:bot", ClientID: "bot", DelegationDepth: 1},
		IssuedAt:   fixedNow,
		ExpiresAt:  fixedNow.Add(300 * time.Second),
	})

	// 2. ACT & 3. ASSERT
	if _, err := ring.VerifyDelegationToken(algNoneToken, "urn:mcp:finance-tools", fixedNow); err == nil {
		t.Fatalf("alg:none token MUST be rejected")
	}
	if _, err := ring.VerifyDelegationToken(validSigned.Token, "urn:mcp:hr-tools", fixedNow); err == nil {
		t.Fatalf("wrong audience token MUST be rejected")
	}
	if _, err := ring.VerifyDelegationToken(validSigned.Token, "urn:mcp:finance-tools", fixedNow.Add(335*time.Second)); err == nil {
		t.Fatalf("expired token past 30s skew MUST be rejected")
	}
	if _, err := ring.SignDelegationToken(domain.SignDelegationJWTInput{
		SubjectSub: "usr_alice",
		Audience:   "urn:mcp:finance-tools",
		IssuedAt:   fixedNow,
		ExpiresAt:  fixedNow.Add(600 * time.Second),
	}); err == nil {
		t.Fatalf("TTL > 300s MUST be refused at signing layer")
	}
	if err := ring.RetireKey("key_missing", fixedNow); err == nil {
		t.Fatalf("retiring unknown kid MUST return error")
	}
}

