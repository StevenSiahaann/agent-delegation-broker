package mockidp

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

// MockEnterpriseIdP simulates Okta / Microsoft Entra ID locally for OIDC (PKCE + RFC 9207)
// and SAML 2.0 with ephemeral runtime keys (zero hardcoded private keys in Git).
type MockEnterpriseIdP struct {
	Server      *httptest.Server
	IssuerURL   string
	OIDCKid     string
	OIDCPubKey  ed25519.PublicKey
	OIDCPrivKey ed25519.PrivateKey
	SAMLCert    *x509.Certificate
	SAMLPrivKey ed25519.PrivateKey

	mu        sync.Mutex
	authCodes map[string]issuedAuthCode
	nowFn     func() time.Time
}

type issuedAuthCode struct {
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Nonce         string
	SubjectSub    string
	SessionIndex  string
	Scopes        []string
}

func Start(nowFn func() time.Time) (*MockEnterpriseIdP, error) {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	oidcPub, oidcPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mock oidc key: %w", err)
	}

	samlPub, samlPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mock saml key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mock-enterprise-idp.local"},
		NotBefore:    nowFn().Add(-time.Hour),
		NotAfter:     nowFn().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, samlPub, samlPriv)
	if err != nil {
		return nil, fmt.Errorf("create mock saml x509 cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse mock saml x509 cert: %w", err)
	}

	idp := &MockEnterpriseIdP{
		OIDCKid:     "mock_idp_kid_1",
		OIDCPubKey:  oidcPub,
		OIDCPrivKey: oidcPriv,
		SAMLCert:    cert,
		SAMLPrivKey: samlPriv,
		authCodes:   make(map[string]issuedAuthCode),
		nowFn:       nowFn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("GET /.well-known/jwks.json", idp.handleJWKS)
	mux.HandleFunc("POST /oauth/token", idp.handleToken)

	idp.Server = httptest.NewServer(mux)
	idp.IssuerURL = idp.Server.URL
	return idp, nil
}

func (m *MockEnterpriseIdP) Close() {
	if m.Server != nil {
		m.Server.Close()
	}
}

// SimulateUserOIDCLogin parses the broker's authorization redirect URL and mints an authorization code
// bound to the user's identity, PKCE challenge, and nonce — returning the callback query parameters.
func (m *MockEnterpriseIdP) SimulateUserOIDCLogin(authURL, subjectSub, sessionIndex string, scopes []string) (code, state, iss string, err error) {
	parsed, err := url.Parse(authURL)
	if err != nil {
		return "", "", "", err
	}
	q := parsed.Query()
	if q.Get("code_challenge_method") != domain.PKCEMethodS256 || q.Get("code_challenge") == "" {
		return "", "", "", fmt.Errorf("mock idp requires PKCE S256")
	}

	code, err = domain.GenerateOpaqueToken(24)
	if err != nil {
		return "", "", "", err
	}

	m.mu.Lock()
	m.authCodes[code] = issuedAuthCode{
		ClientID:      q.Get("client_id"),
		RedirectURI:   q.Get("redirect_uri"),
		CodeChallenge: q.Get("code_challenge"),
		Nonce:         q.Get("nonce"),
		SubjectSub:    subjectSub,
		SessionIndex:  sessionIndex,
		Scopes:        scopes,
	}
	m.mu.Unlock()

	return code, q.Get("state"), m.IssuerURL, nil
}

// IssueSignedSAMLResponse builds and signs a SAML 2.0 Response XML and returns its base64 encoding.
func (m *MockEnterpriseIdP) IssueSignedSAMLResponse(
	inResponseTo, audience, subjectSub, sessionIndex string,
	scopes []string,
) (string, []byte, error) {
	now := m.nowFn().UTC()
	assertionID := "assert_" + strings.ReplaceAll(uuidv7.MustNew(), "-", "")
	responseID := "resp_" + strings.ReplaceAll(uuidv7.MustNew(), "-", "")

	assertion := domain.SAMLAssertionXML{
		ID:           assertionID,
		IssueInstant: now.Format(time.RFC3339),
		Issuer:       m.IssuerURL,
		Subject:      domain.SAMLSubjectXML{NameID: subjectSub},
		Conditions: domain.SAMLConditionsXML{
			NotBefore:    now.Add(-10 * time.Second).Format(time.RFC3339),
			NotOnOrAfter: now.Add(5 * time.Minute).Format(time.RFC3339),
			AudienceRestriction: domain.SAMLAudienceRestrictionXML{
				Audiences: []string{audience},
			},
		},
		AuthnStatement: domain.SAMLAuthnStatementXML{
			AuthnInstant: now.Format(time.RFC3339),
			SessionIndex: sessionIndex,
		},
		AttributeStatement: &domain.SAMLAttributeStmtXML{
			Attributes: []domain.SAMLAttributeXML{
				{Name: "agent_scopes", Values: []string{strings.Join(scopes, " ")}},
			},
		},
	}

	if err := domain.SignSAMLAssertion(&assertion, m.SAMLPrivKey); err != nil {
		return "", nil, err
	}

	resp := domain.SAMLResponseXML{
		ID:           responseID,
		InResponseTo: inResponseTo,
		IssueInstant: now.Format(time.RFC3339),
		Destination:  audience,
		Issuer:       m.IssuerURL,
		Status: domain.SAMLStatusXML{
			StatusCode: domain.SAMLStatusCodeXML{Value: "urn:oasis:names:tc:SAML:2.0:status:Success"},
		},
		Assertion: assertion,
	}

	rawXML, err := xml.Marshal(resp)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(rawXML), rawXML, nil
}

func (m *MockEnterpriseIdP) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                        m.IssuerURL,
		"authorization_endpoint":                        m.IssuerURL + "/oauth/authorize",
		"token_endpoint":                                m.IssuerURL + "/oauth/token",
		"jwks_uri":                                      m.IssuerURL + "/.well-known/jwks.json",
		"authorization_response_iss_parameter_supported": true,
	})
}

func (m *MockEnterpriseIdP) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(m.OIDCPubKey),
				"kid": m.OIDCKid,
				"alg": "EdDSA",
				"use": "sig",
			},
		},
	})
}

func (m *MockEnterpriseIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	code := r.FormValue("code")
	verifier := r.FormValue("code_verifier")
	clientID := r.FormValue("client_id")
	redirectURI := r.FormValue("redirect_uri")

	m.mu.Lock()
	entry, ok := m.authCodes[code]
	delete(m.authCodes, code)
	m.mu.Unlock()

	if !ok || entry.ClientID != clientID || entry.RedirectURI != redirectURI || !domain.VerifyPKCE(verifier, entry.CodeChallenge) {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}

	now := m.nowFn().UTC()
	hdrJSON, _ := json.Marshal(map[string]any{
		"alg": "EdDSA",
		"typ": "JWT",
		"kid": m.OIDCKid,
	})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss":    m.IssuerURL,
		"sub":    entry.SubjectSub,
		"aud":    entry.ClientID,
		"iat":    now.Unix(),
		"nbf":    now.Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"nonce":  entry.Nonce,
		"sid":    entry.SessionIndex,
		"scopes": entry.Scopes,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(m.OIDCPrivKey, []byte(signingInput))
	idToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id_token":     idToken,
		"access_token": "idp_opaque_access_token",
		"token_type":   "Bearer",
		"expires_in":   300,
		"scope":        strings.Join(entry.Scopes, " "),
	})
}

