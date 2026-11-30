package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	agentdomain "github.com/enterprise/agent-delegation-broker/internal/modules/agentregistry/domain"
)

func TestVerifyClientAssertion_RFC7523(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tokenEndpoint := "https://broker.acme.corp/t/acme/oauth/token"

	// 2. ACT
	assertion, jti, err := agentdomain.SignClientAssertion("finance-copilot", tokenEndpoint, priv, fixedNow)
	if err != nil {
		t.Fatalf("SignClientAssertion: %v", err)
	}
	verifiedJTI, verifyErr := agentdomain.VerifyClientAssertion(assertion, "finance-copilot", tokenEndpoint, pub, fixedNow.Add(10*time.Second))
	_, wrongAudErr := agentdomain.VerifyClientAssertion(assertion, "finance-copilot", "https://other.endpoint/token", pub, fixedNow)
	_, expiredErr := agentdomain.VerifyClientAssertion(assertion, "finance-copilot", tokenEndpoint, pub, fixedNow.Add(5*time.Minute))

	// 3. ASSERT
	if verifyErr != nil || verifiedJTI != jti {
		t.Fatalf("expected valid client assertion, got jti=%s err=%v", verifiedJTI, verifyErr)
	}
	if wrongAudErr == nil || wrongAudErr.Code != "CLIENT_ASSERTION_INVALID" {
		t.Fatalf("expected CLIENT_ASSERTION_INVALID for wrong aud, got %v", wrongAudErr)
	}
	if expiredErr == nil || expiredErr.Code != "CLIENT_ASSERTION_EXPIRED" {
		t.Fatalf("expected CLIENT_ASSERTION_EXPIRED, got %v", expiredErr)
	}
}

func TestVerifyDPoPProof_RFC9449(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	targetURL := "https://mcp.acme.corp/tools/read_invoice"
	accessToken := "eyJ.sample.jwt"

	// 2. ACT
	proof, expectedJKT, err := agentdomain.SignDPoPProof("POST", targetURL, accessToken, priv, fixedNow)
	if err != nil {
		t.Fatalf("SignDPoPProof: %v", err)
	}
	verified, verifyErr := agentdomain.VerifyDPoPProof(proof, "POST", targetURL, accessToken, fixedNow.Add(5*time.Second))
	_, wrongMethodErr := agentdomain.VerifyDPoPProof(proof, "GET", targetURL, accessToken, fixedNow)
	_, wrongAthErr := agentdomain.VerifyDPoPProof(proof, "POST", targetURL, "different.jwt", fixedNow)

	// Security check: DPoP proof leaking private key parameter 'd' MUST be rejected (RFC 9449 §4.2)
	leakyHdr, _ := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "EdDSA",
		"jwk": map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
			"d":   "leaked-private-key",
		},
	})
	leakyPayload, _ := json.Marshal(map[string]any{"jti": "1", "htm": "POST", "htu": targetURL, "iat": fixedNow.Unix()})
	leakyInput := base64.RawURLEncoding.EncodeToString(leakyHdr) + "." + base64.RawURLEncoding.EncodeToString(leakyPayload)
	leakySig := ed25519.Sign(priv, []byte(leakyInput))
	leakyProof := leakyInput + "." + base64.RawURLEncoding.EncodeToString(leakySig)
	_, leakyErr := agentdomain.VerifyDPoPProof(leakyProof, "POST", targetURL, "", fixedNow)

	// 3. ASSERT
	if verifyErr != nil || verified.JKT != expectedJKT || verified.JTI == "" {
		t.Fatalf("expected valid DPoP proof, got %+v err=%v", verified, verifyErr)
	}
	if wrongMethodErr == nil || wrongAthErr == nil || leakyErr == nil {
		t.Fatalf("expected wrong htm, wrong ath, and leaky private jwk DPoP proofs to be rejected")
	}
}

