package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	delegationdomain "github.com/enterprise/agent-delegation-broker/internal/modules/delegation/domain"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

const (
	MaxClientAssertionLifetime = 120 * time.Second
	DPoPTypeHeader             = "dpop+jwt"
	DPoPMaxClockSkew           = 60 * time.Second
)

type AgentStatus string

const (
	AgentStatusActive    AgentStatus = "ACTIVE"
	AgentStatusSuspended AgentStatus = "SUSPENDED"
	AgentStatusRevoked   AgentStatus = "REVOKED"
)

type AgentIdentity struct {
	ID               string
	TenantID         string
	ClientID         string
	DisplayName      string
	PublicKey        ed25519.PublicKey
	MaxAllowedScopes []string
	AllowedAudiences []string
	RequireDPoP      bool
	Status           AgentStatus
	Version          int
}

func (a *AgentIdentity) IsAudienceAllowed(audience string) bool {
	return slices.Contains(a.AllowedAudiences, audience)
}

type ResourceServer struct {
	ID          string
	TenantID    string
	ClientID    string
	AudienceURI string
	DisplayName string
	PublicKey   ed25519.PublicKey
	Status      string
	Version     int
}

type clientAssertionHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type clientAssertionClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
}

// SignClientAssertion creates an RFC 7523 private_key_jwt Ed25519 client assertion.
func SignClientAssertion(clientID, tokenEndpoint string, privKey ed25519.PrivateKey, now time.Time) (string, string, error) {
	jti, err := uuidv7.New()
	if err != nil {
		return "", "", err
	}
	hdrJSON, err := json.Marshal(clientAssertionHeader{Alg: "EdDSA", Typ: "JWT"})
	if err != nil {
		return "", "", err
	}
	iat := now.UTC().Unix()
	claimsJSON, err := json.Marshal(clientAssertionClaims{
		Iss: clientID,
		Sub: clientID,
		Aud: tokenEndpoint,
		Iat: iat,
		Exp: iat + 60,
		Jti: jti,
	})
	if err != nil {
		return "", "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(privKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), jti, nil
}

// VerifyClientAssertion validates an RFC 7523 Ed25519 private_key_jwt assertion and returns its JTI for replay checking.
func VerifyClientAssertion(assertionJWT, expectedClientID, expectedAudience string, pubKey ed25519.PublicKey, now time.Time) (string, *domainerrors.DomainError) {
	parts := strings.Split(assertionJWT, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "Malformed client_assertion JWT")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "Invalid client_assertion header encoding")
	}
	var hdr clientAssertionHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion must use EdDSA algorithm")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "Invalid client_assertion signature format")
	}
	if !ed25519.Verify(pubKey, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion cryptographic signature failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "Invalid client_assertion payload encoding")
	}
	var claims clientAssertionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "Invalid client_assertion payload JSON")
	}

	if claims.Iss != expectedClientID || claims.Sub != expectedClientID {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion iss and sub must equal registered client_id")
	}
	if claims.Aud != expectedAudience {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion aud does not match target endpoint")
	}
	if strings.TrimSpace(claims.Jti) == "" {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion jti is required for replay defense")
	}

	nowSec := now.UTC().Unix()
	if claims.Exp <= claims.Iat || claims.Exp-claims.Iat > int64(MaxClientAssertionLifetime.Seconds()) {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_INVALID", "client_assertion lifetime exceeds maximum 120 seconds")
	}
	if nowSec > claims.Exp+30 || nowSec < claims.Iat-30 {
		return "", domainerrors.Unauthorized("CLIENT_ASSERTION_EXPIRED", "client_assertion is expired or not yet valid")
	}

	return claims.Jti, nil
}

// ==============================================================================
// RFC 9449 DPoP (Demonstrating Proof-of-Possession) Signer & Verifier
// ==============================================================================

type dpopHeader struct {
	Typ string         `json:"typ"`
	Alg string         `json:"alg"`
	JWK map[string]any `json:"jwk"`
}

type dpopClaims struct {
	Jti string `json:"jti"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Iat int64  `json:"iat"`
	Ath string `json:"ath,omitempty"`
}

type VerifiedDPoP struct {
	JTI string
	JKT string
}

// SignDPoPProof constructs an RFC 9449 Ed25519 DPoP proof JWT bound to HTTP method, URL, and optional access token hash (`ath`).
func SignDPoPProof(htm, htu, accessToken string, privKey ed25519.PrivateKey, now time.Time) (string, string, error) {
	pubKey := privKey.Public().(ed25519.PublicKey)
	jti, err := uuidv7.New()
	if err != nil {
		return "", "", err
	}

	hdr := dpopHeader{
		Typ: DPoPTypeHeader,
		Alg: "EdDSA",
		JWK: map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pubKey),
		},
	}
	claims := dpopClaims{
		Jti: jti,
		Htm: strings.ToUpper(htm),
		Htu: htu,
		Iat: now.UTC().Unix(),
	}
	if accessToken != "" {
		hash := sha256.Sum256([]byte(accessToken))
		claims.Ath = base64.RawURLEncoding.EncodeToString(hash[:])
	}

	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return "", "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(privKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), delegationdomain.ComputeEd25519Thumbprint(pubKey), nil
}

// VerifyDPoPProof strictly validates an RFC 9449 Ed25519 DPoP proof and returns its JTI and RFC 7638 JKT thumbprint.
func VerifyDPoPProof(dpopJWT, expectedHTM, expectedHTU, expectedAccessToken string, now time.Time) (*VerifiedDPoP, *domainerrors.DomainError) {
	parts := strings.Split(dpopJWT, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, dpopError("Malformed DPoP proof JWT")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, dpopError("Invalid DPoP header encoding")
	}
	var hdr dpopHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, dpopError("Invalid DPoP header JSON")
	}

	if hdr.Typ != DPoPTypeHeader || hdr.Alg != "EdDSA" || hdr.JWK == nil {
		return nil, dpopError("DPoP proof must have typ='dpop+jwt', alg='EdDSA', and embedded public jwk")
	}

	// RFC 9449 §4.2: Embedded JWK MUST NOT contain private key material!
	if _, hasPrivate := hdr.JWK["d"]; hasPrivate {
		return nil, dpopError("DPoP header jwk must not contain private key parameter 'd'")
	}

	kty, _ := hdr.JWK["kty"].(string)
	crv, _ := hdr.JWK["crv"].(string)
	xStr, _ := hdr.JWK["x"].(string)
	if kty != "OKP" || crv != "Ed25519" || xStr == "" {
		return nil, dpopError("DPoP jwk must be an Ed25519 OKP public key")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, dpopError("Invalid Ed25519 public key in DPoP jwk")
	}
	pubKey := ed25519.PublicKey(pubBytes)

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, dpopError("Invalid DPoP signature encoding")
	}
	if !ed25519.Verify(pubKey, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return nil, dpopError("DPoP proof signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, dpopError("Invalid DPoP payload encoding")
	}
	var claims dpopClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, dpopError("Invalid DPoP payload JSON")
	}

	if strings.TrimSpace(claims.Jti) == "" {
		return nil, dpopError("DPoP proof missing jti")
	}
	if !strings.EqualFold(claims.Htm, expectedHTM) {
		return nil, dpopError(fmt.Sprintf("DPoP htm '%s' does not match HTTP method '%s'", claims.Htm, expectedHTM))
	}
	if claims.Htu != expectedHTU {
		return nil, dpopError("DPoP htu does not match target endpoint URI")
	}

	nowSec := now.UTC().Unix()
	maxSkew := int64(DPoPMaxClockSkew.Seconds())
	if nowSec-claims.Iat > maxSkew || claims.Iat-nowSec > maxSkew {
		return nil, dpopError("DPoP proof iat is outside acceptable 60-second window")
	}

	if expectedAccessToken != "" {
		expectedHash := sha256.Sum256([]byte(expectedAccessToken))
		expectedAth := base64.RawURLEncoding.EncodeToString(expectedHash[:])
		if subtle.ConstantTimeCompare([]byte(claims.Ath), []byte(expectedAth)) != 1 {
			return nil, dpopError("DPoP ath claim does not match bound access token hash")
		}
	}

	return &VerifiedDPoP{
		JTI: claims.Jti,
		JKT: delegationdomain.ComputeEd25519Thumbprint(pubKey),
	}, nil
}

func dpopError(detail string) *domainerrors.DomainError {
	return domainerrors.New("DPOP_PROOF_INVALID", "Invalid DPoP Proof", http.StatusUnauthorized, detail, nil)
}

