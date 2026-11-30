package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
)

func makeEphemeralSAMLIdP(t *testing.T, now time.Time) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "idp.acme.corp"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, priv
}

func buildSignedResponseXML(t *testing.T, priv ed25519.PrivateKey, now time.Time) []byte {
	t.Helper()
	assertion := domain.SAMLAssertionXML{
		ID:           "assert_001",
		IssueInstant: now.Format(time.RFC3339),
		Issuer:       "https://idp.acme.corp",
		Subject:      domain.SAMLSubjectXML{NameID: "usr_alice@acme.corp"},
		Conditions: domain.SAMLConditionsXML{
			NotBefore:           now.Add(-10 * time.Second).Format(time.RFC3339),
			NotOnOrAfter:        now.Add(5 * time.Minute).Format(time.RFC3339),
			AudienceRestriction: domain.SAMLAudienceRestrictionXML{Audiences: []string{"https://broker.acme.corp/sp"}},
		},
		AuthnStatement: domain.SAMLAuthnStatementXML{
			AuthnInstant: now.Format(time.RFC3339),
			SessionIndex: "saml_sess_99",
		},
		AttributeStatement: &domain.SAMLAttributeStmtXML{
			Attributes: []domain.SAMLAttributeXML{
				{Name: "agent_scopes", Values: []string{"invoices:read reports:summary admin:*"}},
			},
		},
	}
	if err := domain.SignSAMLAssertion(&assertion, priv); err != nil {
		t.Fatalf("SignSAMLAssertion: %v", err)
	}
	resp := domain.SAMLResponseXML{
		ID:           "resp_001",
		InResponseTo: "req_123",
		IssueInstant: now.Format(time.RFC3339),
		Destination:  "https://broker.acme.corp/sp/acs",
		Issuer:       "https://idp.acme.corp",
		Status:       domain.SAMLStatusXML{StatusCode: domain.SAMLStatusCodeXML{Value: "urn:oasis:names:tc:SAML:2.0:status:Success"}},
		Assertion:    assertion,
	}
	raw, err := xml.Marshal(resp)
	if err != nil {
		t.Fatalf("xml.Marshal: %v", err)
	}
	return raw
}

func TestSAMLGuard_ValidatesLegitimateSignedAssertionAndStripsWildcards(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	cert, priv := makeEphemeralSAMLIdP(t, fixedNow)
	rawXML := buildSignedResponseXML(t, priv, fixedNow)

	// 2. ACT
	verified, err := domain.VerifySAMLResponse(rawXML, domain.SAMLVerifyConfig{
		ExpectedIssuer:     "https://idp.acme.corp",
		ExpectedAudience:   "https://broker.acme.corp/sp",
		ExpectedInResponse: "req_123",
		IdPCertificate:     cert,
		Now:                fixedNow,
	})

	// 3. ASSERT
	if err != nil {
		t.Fatalf("expected valid SAML assertion, got %v", err)
	}
	if verified.SubjectSub != "usr_alice@acme.corp" || verified.SessionIndex != "saml_sess_99" || verified.AssertionID != "assert_001" {
		t.Fatalf("unexpected verified assertion: %+v", verified)
	}
	if len(verified.Scopes) != 2 || verified.Scopes[0] != "invoices:read" || verified.Scopes[1] != "reports:summary" {
		t.Fatalf("expected normalized scopes without wildcard, got %v", verified.Scopes)
	}
}

func TestSAMLGuard_BlocksXXEAndXSWAttacksAndTampering(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	cert, priv := makeEphemeralSAMLIdP(t, fixedNow)
	validXML := string(buildSignedResponseXML(t, priv, fixedNow))
	cfg := domain.SAMLVerifyConfig{
		ExpectedIssuer:     "https://idp.acme.corp",
		ExpectedAudience:   "https://broker.acme.corp/sp",
		ExpectedInResponse: "req_123",
		IdPCertificate:     cert,
		Now:                fixedNow,
	}

	// Attack 1: XXE / Billion Laughs
	xxeXML := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` + validXML

	// Attack 2: XSW Cloned Assertion (injecting attacker admin assertion alongside signed assertion)
	clonedXSW := strings.Replace(validXML, "</Response>", `<Assertion ID="evil_assert"><Subject><NameID>admin@acme.corp</NameID></Subject></Assertion></Response>`, 1)

	// Attack 3: XSW Duplicate ID attribute
	dupIDXSW := strings.Replace(validXML, `ID="resp_001"`, `ID="assert_001"`, 1)

	// Attack 4: XSW Nested Assertion wrapping inside <Extensions>
	wrappedXSW := strings.Replace(validXML, "<Assertion ", "<Extensions><Assertion ", 1)
	wrappedXSW = strings.Replace(wrappedXSW, "</Assertion>", "</Assertion></Extensions>", 1)

	// Attack 5: Post-signature attribute tampering (privilege escalation)
	tamperedXML := strings.Replace(validXML, "invoices:read", "admin:delete", 1)

	// 2. ACT & 3. ASSERT
	if _, err := domain.VerifySAMLResponse([]byte(xxeXML), cfg); err == nil || err.Code != "SAML_XXE_BLOCKED" {
		t.Fatalf("XXE attack MUST be blocked with SAML_XXE_BLOCKED, got %v", err)
	}
	if _, err := domain.VerifySAMLResponse([]byte(clonedXSW), cfg); err == nil || err.Code != "SAML_XSW_DETECTED" {
		t.Fatalf("Cloned assertion XSW MUST be blocked with SAML_XSW_DETECTED, got %v", err)
	}
	if _, err := domain.VerifySAMLResponse([]byte(dupIDXSW), cfg); err == nil || err.Code != "SAML_XSW_DETECTED" {
		t.Fatalf("Duplicate ID XSW MUST be blocked with SAML_XSW_DETECTED, got %v", err)
	}
	if _, err := domain.VerifySAMLResponse([]byte(wrappedXSW), cfg); err == nil || err.Code != "SAML_XSW_DETECTED" {
		t.Fatalf("Nested wrapping XSW MUST be blocked with SAML_XSW_DETECTED, got %v", err)
	}
	if _, err := domain.VerifySAMLResponse([]byte(tamperedXML), cfg); err == nil || err.Code != "SAML_SIGNATURE_INVALID" {
		t.Fatalf("Tampered assertion MUST be blocked with SAML_SIGNATURE_INVALID, got %v", err)
	}

	// Audience & Expiration checks
	wrongAudCfg := cfg
	wrongAudCfg.ExpectedAudience = "https://other-sp.acme.corp"
	if _, err := domain.VerifySAMLResponse([]byte(validXML), wrongAudCfg); err == nil || err.Code != "SAML_AUDIENCE_MISMATCH" {
		t.Fatalf("Wrong audience MUST fail, got %v", err)
	}

	expiredCfg := cfg
	expiredCfg.Now = fixedNow.Add(10 * time.Minute)
	if _, err := domain.VerifySAMLResponse([]byte(validXML), expiredCfg); err == nil || err.Code != "SAML_ASSERTION_EXPIRED" {
		t.Fatalf("Expired assertion MUST fail, got %v", err)
	}
}

func TestPKCEAndUserSessionLifecycle(t *testing.T) {
	// 1. ARRANGE
	fixedNow := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	pkce, err := domain.GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	sess := &domain.UserSession{
		ID:            "sess-1",
		TenantID:      "tenant-1",
		ExternalSub:   "usr_alice",
		GrantedScopes: []string{"invoices:read"},
		Status:        domain.SessionStatusActive,
		ExpiresAt:     fixedNow.Add(time.Hour),
		Version:       1,
	}

	// 2. ACT & 3. ASSERT
	if !domain.VerifyPKCE(pkce.CodeVerifier, pkce.CodeChallenge) {
		t.Fatalf("valid PKCE verifier must match challenge")
	}
	if domain.VerifyPKCE("short", pkce.CodeChallenge) || domain.VerifyPKCE(pkce.CodeVerifier+"tampered", pkce.CodeChallenge) {
		t.Fatalf("invalid PKCE verifiers must be rejected")
	}
	if !sess.IsActive(fixedNow) || !sess.HasScope("INVOICES:READ") {
		t.Fatalf("expected active session with invoices:read")
	}
	if revErr := sess.Revoke("OIDC_BACKCHANNEL_LOGOUT", fixedNow); revErr != nil {
		t.Fatalf("Revoke failed: %v", revErr)
	}
	if sess.IsActive(fixedNow) || len(sess.PullDomainEvents()) != 1 {
		t.Fatalf("expected revoked session and 1 domain event")
	}
	if dupErr := sess.Revoke("DUP", fixedNow); dupErr == nil || dupErr.Code != "SESSION_ALREADY_REVOKED" {
		t.Fatalf("expected SESSION_ALREADY_REVOKED, got %v", dupErr)
	}
	if meta := domain.GenerateSPMetadataXML("https://sp", "https://sp/acs", "https://sp/slo"); !strings.Contains(meta, "WantAssertionsSigned=\"true\"") {
		t.Fatalf("SP metadata must enforce WantAssertionsSigned=true")
	}
}

