package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"time"
)

// RFC 7636 PKCE (S256 ONLY per RFC 9700) & OIDC Anti-CSRF / Anti-Mix-Up State Binding.

const (
	PKCEMethodS256 = "S256"
)

type PKCEPair struct {
	CodeVerifier  string
	CodeChallenge string
	Method        string
}

type OidcAuthRequestState struct {
	State           string
	Nonce           string
	CodeVerifier    string
	TenantID        string
	IdPConnectionID string
	ExpectedIssuer  string // RFC 9207 OAuth Mix-Up Defense
	RedirectURI     string
	ExpiresAt       time.Time
}

type SamlAuthnRequestState struct {
	RequestID       string
	TenantID        string
	IdPConnectionID string
	ExpectedIssuer  string
	RelayState      string
	ExpiresAt       time.Time
}

func GeneratePKCE() (*PKCEPair, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	challenge := ComputePKCEChallenge(verifier)
	return &PKCEPair{
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		Method:        PKCEMethodS256,
	}, nil
}

func ComputePKCEChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func VerifyPKCE(verifier, expectedChallenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	computed := ComputePKCEChallenge(verifier)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

func GenerateOpaqueToken(numBytes int) (string, error) {
	if numBytes < 16 {
		numBytes = 16
	}
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate opaque token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

