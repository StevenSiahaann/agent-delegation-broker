package application

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/security"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

const (
	oidcStateTTL          = 10 * time.Minute
	oidcClockSkew         = 30 * time.Second
	defaultSessionTTL     = 8 * time.Hour
	replayNamespaceNonce  = "oidc_nonce"
)

type OidcBridgeHandler struct {
	idpClient     OidcIdPClientPort
	stateStore    AuthStateStorePort
	replayCache   ReplayCachePort
	sessionRepo   UserSessionRepositoryPort
	ssrfOptions   security.SSRFPolicyOptions
	nowFn         func() time.Time
}

func NewOidcBridgeHandler(
	idpClient OidcIdPClientPort,
	stateStore AuthStateStorePort,
	replayCache ReplayCachePort,
	sessionRepo UserSessionRepositoryPort,
	ssrfOptions security.SSRFPolicyOptions,
	nowFn func() time.Time,
) *OidcBridgeHandler {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &OidcBridgeHandler{
		idpClient:   idpClient,
		stateStore:  stateStore,
		replayCache: replayCache,
		sessionRepo: sessionRepo,
		ssrfOptions: ssrfOptions,
		nowFn:       nowFn,
	}
}

type InitiateOidcLoginOutput struct {
	AuthorizationURL string
	State            string
}

// InitiateOidcLogin validates the IdP issuer (SSRF Guard), generates PKCE S256 + state + nonce,
// binds them to the specific IdP & issuer (RFC 9207 anti Mix-Up), and returns the authorization URL.
func (h *OidcBridgeHandler) InitiateOidcLogin(
	ctx context.Context,
	conn OidcConnectionConfig,
	requestedScopes []string,
) (*InitiateOidcLoginOutput, *domainerrors.DomainError, error) {
	if _, ssrfErr := security.ValidateOutboundURL(ctx, conn.IssuerURL, h.ssrfOptions); ssrfErr != nil {
		return nil, ssrfErr, nil
	}

	discovery, err := h.idpClient.FetchDiscovery(ctx, conn.IssuerURL)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	if discovery.Issuer != conn.IssuerURL {
		return nil, domainerrors.Unauthorized("OIDC_ISSUER_MISMATCH", "Discovery document issuer does not match configured IdP issuer"), nil
	}
	if _, ssrfErr := security.ValidateOutboundURL(ctx, discovery.AuthorizationEndpoint, h.ssrfOptions); ssrfErr != nil {
		return nil, ssrfErr, nil
	}

	pkce, err := domain.GeneratePKCE()
	if err != nil {
		return nil, nil, err
	}
	state, err := domain.GenerateOpaqueToken(24)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := domain.GenerateOpaqueToken(24)
	if err != nil {
		return nil, nil, err
	}

	now := h.nowFn().UTC()
	authState := domain.OidcAuthRequestState{
		State:           state,
		Nonce:           nonce,
		CodeVerifier:    pkce.CodeVerifier,
		TenantID:        conn.TenantID,
		IdPConnectionID: conn.ID,
		ExpectedIssuer:  discovery.Issuer,
		RedirectURI:     conn.RedirectURI,
		ExpiresAt:       now.Add(oidcStateTTL),
	}
	if err := h.stateStore.SaveOidcState(ctx, authState); err != nil {
		return nil, nil, fmt.Errorf("save oidc state: %w", err)
	}

	scopes := append([]string{"openid", "profile", "email"}, requestedScopes...)
	authURL, err := url.Parse(discovery.AuthorizationEndpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("parse authorization endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", conn.ClientID)
	q.Set("redirect_uri", conn.RedirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkce.CodeChallenge)
	q.Set("code_challenge_method", pkce.Method)
	authURL.RawQuery = q.Encode()

	return &InitiateOidcLoginOutput{
		AuthorizationURL: authURL.String(),
		State:            state,
	}, nil, nil
}

type CompleteOidcCallbackInput struct {
	Connection OidcConnectionConfig
	Code       string
	State      string
	CallbackIss string // RFC 9207 `iss` query parameter when returned by IdP
}

type oidcIDTokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type oidcIDTokenClaims struct {
	Iss    string   `json:"iss"`
	Sub    string   `json:"sub"`
	Aud    string   `json:"aud"`
	Exp    int64    `json:"exp"`
	Iat    int64    `json:"iat"`
	Nbf    int64    `json:"nbf"`
	Nonce  string   `json:"nonce"`
	Sid    string   `json:"sid"`
	Scopes []string `json:"scopes"`
	Scope  string   `json:"scope"`
}

// CompleteOidcCallback enforces RFC 9700 / RFC 9207 anti-Mix-Up, PKCE code exchange,
// EdDSA JWKS verification (no alg:none/HS256), constant-time nonce match + replay cache,
// and persists a verified UserSession.
func (h *OidcBridgeHandler) CompleteOidcCallback(
	ctx context.Context,
	in CompleteOidcCallbackInput,
) (*domain.UserSession, *domainerrors.DomainError, error) {
	if strings.TrimSpace(in.Code) == "" || strings.TrimSpace(in.State) == "" {
		return nil, domainerrors.Unauthorized("OIDC_INVALID_CALLBACK", "Missing required authorization code or state"), nil
	}

	now := h.nowFn().UTC()
	authState, found, err := h.stateStore.ConsumeOidcState(ctx, in.State, now)
	if err != nil {
		return nil, nil, fmt.Errorf("consume oidc state: %w", err)
	}
	if !found {
		return nil, domainerrors.Unauthorized("OIDC_INVALID_STATE", "OIDC state is invalid, expired, or already consumed"), nil
	}

	// Verify state belongs to the exact tenant & IdP route invoked
	if authState.TenantID != in.Connection.TenantID || authState.IdPConnectionID != in.Connection.ID {
		return nil, domainerrors.Unauthorized("OIDC_MIXUP_DETECTED", "OIDC state does not belong to this tenant/IdP route"), nil
	}

	discovery, err := h.idpClient.FetchDiscovery(ctx, in.Connection.IssuerURL)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch oidc discovery: %w", err)
	}

	// RFC 9207 Mix-Up Defense: if callback carries `iss` OR discovery advertises iss param support, verify strict equality
	if in.CallbackIss != "" && in.CallbackIss != authState.ExpectedIssuer {
		return nil, domainerrors.Unauthorized("OIDC_MIXUP_DETECTED", "Callback iss parameter does not match expected IdP issuer (RFC 9207)"), nil
	}
	if discovery.AuthorizationResponseIssParamSupp && in.CallbackIss == "" {
		return nil, domainerrors.Unauthorized("OIDC_MIXUP_DETECTED", "Missing mandatory RFC 9207 iss parameter in authorization response"), nil
	}

	if _, ssrfErr := security.ValidateOutboundURL(ctx, discovery.TokenEndpoint, h.ssrfOptions); ssrfErr != nil {
		return nil, ssrfErr, nil
	}
	if _, ssrfErr := security.ValidateOutboundURL(ctx, discovery.JWKSURI, h.ssrfOptions); ssrfErr != nil {
		return nil, ssrfErr, nil
	}

	tokenRes, err := h.idpClient.ExchangeAuthorizationCode(
		ctx,
		discovery.TokenEndpoint,
		in.Connection.ClientID,
		in.Connection.ClientSecret,
		in.Code,
		authState.RedirectURI,
		authState.CodeVerifier,
	)
	if err != nil {
		return nil, domainerrors.Unauthorized("OIDC_CODE_EXCHANGE_FAILED", "Authorization code exchange rejected by IdP"), nil
	}

	jwks, err := h.idpClient.FetchEd25519JWKS(ctx, discovery.JWKSURI)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch oidc jwks: %w", err)
	}

	claims, verifyErr := verifyOidcIDToken(tokenRes.IDToken, jwks, authState.ExpectedIssuer, in.Connection.ClientID, authState.Nonce, now)
	if verifyErr != nil {
		return nil, verifyErr, nil
	}

	// Single-use nonce replay claim
	claimed, err := h.replayCache.ClaimOnce(ctx, replayNamespaceNonce, authState.TenantID+":"+claims.Nonce, oidcStateTTL)
	if err != nil {
		return nil, nil, fmt.Errorf("claim oidc nonce: %w", err)
	}
	if !claimed {
		return nil, domainerrors.Unauthorized("REPLAY_DETECTED", "OIDC ID token nonce replay detected"), nil
	}

	var rawScopes []string
	rawScopes = append(rawScopes, claims.Scopes...)
	if claims.Scope != "" {
		rawScopes = append(rawScopes, strings.Fields(claims.Scope)...)
	}
	if tokenRes.Scope != "" {
		rawScopes = append(rawScopes, strings.Fields(tokenRes.Scope)...)
	}

	sessionID, err := uuidv7.New()
	if err != nil {
		return nil, nil, err
	}

	session := &domain.UserSession{
		ID:              sessionID,
		TenantID:        in.Connection.TenantID,
		IdPConnectionID: in.Connection.ID,
		Protocol:        domain.ProtocolOIDC,
		ExternalSub:     claims.Sub,
		IdPSessionIndex: claims.Sid,
		GrantedScopes:   domain.NormalizeScopes(rawScopes),
		Status:          domain.SessionStatusActive,
		ExpiresAt:       now.Add(defaultSessionTTL),
		Version:         1,
	}

	if err := h.sessionRepo.Save(ctx, session); err != nil {
		return nil, nil, fmt.Errorf("save user session: %w", err)
	}

	return session, nil, nil
}

func verifyOidcIDToken(
	rawJWT string,
	jwks map[string]ed25519.PublicKey,
	expectedIssuer, expectedAudience, expectedNonce string,
	now time.Time,
) (*oidcIDTokenClaims, *domainerrors.DomainError) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Malformed OIDC id_token structure")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Invalid id_token header encoding")
	}
	var hdr oidcIDTokenHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Invalid id_token header JSON")
	}

	// Strict whitelist: reject alg:none and symmetric HS256
	if hdr.Alg != "EdDSA" || hdr.Kid == "" {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Disallowed id_token signing algorithm or missing kid")
	}

	pubKey, ok := jwks[hdr.Kid]
	if !ok {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Unknown id_token signing key kid")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Invalid id_token signature format")
	}
	if !ed25519.Verify(pubKey, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "id_token signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Invalid id_token payload encoding")
	}
	var claims oidcIDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "Invalid id_token payload JSON")
	}

	if claims.Iss != expectedIssuer {
		return nil, domainerrors.Unauthorized("OIDC_ISSUER_MISMATCH", "id_token issuer mismatch")
	}
	if claims.Aud != expectedAudience {
		return nil, domainerrors.Unauthorized("OIDC_AUDIENCE_MISMATCH", "id_token audience mismatch")
	}
	if strings.TrimSpace(claims.Sub) == "" {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_INVALID", "id_token missing subject (sub)")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, domainerrors.Unauthorized("OIDC_NONCE_MISMATCH", "id_token nonce does not match login request")
	}

	nowSec := now.UTC().Unix()
	skew := int64(oidcClockSkew.Seconds())
	if nowSec > claims.Exp+skew {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_EXPIRED", "id_token has expired")
	}
	if claims.Nbf > 0 && nowSec < claims.Nbf-skew {
		return nil, domainerrors.Unauthorized("OIDC_ID_TOKEN_NOT_YET_VALID", "id_token is not yet valid")
	}

	return &claims, nil
}

// Helper for HTTP status alignment when mapping upstream circuit breaker outages.
var ErrUpstreamIdPUnavailable = domainerrors.New(
	"UPSTREAM_IDP_UNAVAILABLE",
	"Upstream Identity Provider Unavailable",
	http.StatusServiceUnavailable,
	"Enterprise Identity Provider is temporarily unavailable (circuit breaker open)",
	nil,
)

