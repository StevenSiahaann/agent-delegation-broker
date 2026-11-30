package application

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
)

// ReplayCachePort enforces atomic single-use claims (OIDC nonce, SAML Assertion ID) against replay attacks.
type ReplayCachePort interface {
	// ClaimOnce returns true ONLY the first time (namespace, key) is seen within ttl.
	ClaimOnce(ctx context.Context, namespace, key string, ttl time.Duration) (bool, error)
}

// AuthStateStorePort persists ephemeral short-lived OIDC/SAML login correlation states.
type AuthStateStorePort interface {
	SaveOidcState(ctx context.Context, state domain.OidcAuthRequestState) error
	ConsumeOidcState(ctx context.Context, stateKey string, now time.Time) (*domain.OidcAuthRequestState, bool, error)
	SaveSamlRequest(ctx context.Context, req domain.SamlAuthnRequestState) error
	ConsumeSamlRequest(ctx context.Context, requestID string, now time.Time) (*domain.SamlAuthnRequestState, bool, error)
}

// UserSessionRepositoryPort persists authenticated Enterprise SSO human sessions.
type UserSessionRepositoryPort interface {
	Save(ctx context.Context, session *domain.UserSession) error
	FindByID(ctx context.Context, tenantID, sessionID string) (*domain.UserSession, error)
	FindActiveByIdPSessionIndex(ctx context.Context, tenantID, idpSessionIndex string) ([]*domain.UserSession, error)
}

// OidcDiscoveryDocument represents RFC 8414 / OIDC Discovery 1.0 metadata.
type OidcDiscoveryDocument struct {
	Issuer                             string `json:"issuer"`
	AuthorizationEndpoint              string `json:"authorization_endpoint"`
	TokenEndpoint                      string `json:"token_endpoint"`
	JWKSURI                            string `json:"jwks_uri"`
	AuthorizationResponseIssParamSupp  bool   `json:"authorization_response_iss_parameter_supported"`
}

type OidcTokenExchangeResult struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

// OidcIdPClientPort abstracts outbound OIDC IdP HTTP calls (wrapped by SSRF guard, Circuit Breaker & JWKS Jittered Cache).
type OidcIdPClientPort interface {
	FetchDiscovery(ctx context.Context, issuerURL string) (*OidcDiscoveryDocument, error)
	ExchangeAuthorizationCode(ctx context.Context, tokenEndpoint, clientID, clientSecret, code, redirectURI, codeVerifier string) (*OidcTokenExchangeResult, error)
	FetchEd25519JWKS(ctx context.Context, jwksURI string) (map[string]ed25519.PublicKey, error)
}

type OidcConnectionConfig struct {
	ID           string
	TenantID     string
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURI  string
}

type SamlConnectionConfig struct {
	ID             string
	TenantID       string
	IssuerURL      string
	SSOURL         string
	SPEntityID     string
	ACSURL         string
	IdPCertificate *x509.Certificate
}

