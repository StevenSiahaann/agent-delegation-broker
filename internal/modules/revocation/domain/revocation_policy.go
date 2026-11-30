package domain

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

const (
	TargetTypeJTI         RevocationTargetType = "JTI"
	TargetTypeGrant       RevocationTargetType = "GRANT"
	TargetTypeSession     RevocationTargetType = "SESSION"
	TargetTypeUser        RevocationTargetType = "USER"
	TargetTypeTenantEpoch RevocationTargetType = "TENANT_EPOCH"

	EventTypeBackChannelLogout = "http://schemas.openid.net/event/backchannel-logout"
	EventTypeCaepSessionRevoke = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventTypeCaepCredChange    = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventTypeRiscAcctDisabled  = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"

	WebhookReplayWindowSeconds = 300 // Rule 16: strict 5-minute replay tolerance
	MinRevocationCacheTTL      = 360 * time.Second
)

type RevocationTargetType string

type RevocationEvalInput struct {
	TokenEpoch        int
	ActiveTenantEpoch int
	UserRevoked       bool
	SessionRevoked    bool
	GrantRevoked      bool
	JTIRevoked        bool
}

type RevocationDecision struct {
	Revoked bool
	Reason  string
}

// EvaluateRevocation applies deterministic precedence across all 5 revocation scopes.
func EvaluateRevocation(in RevocationEvalInput) RevocationDecision {
	if in.ActiveTenantEpoch > 0 && in.TokenEpoch < in.ActiveTenantEpoch {
		return RevocationDecision{Revoked: true, Reason: "TENANT_KILL_SWITCH"}
	}
	if in.UserRevoked {
		return RevocationDecision{Revoked: true, Reason: "USER_DEPROVISIONED"}
	}
	if in.SessionRevoked {
		return RevocationDecision{Revoked: true, Reason: "SESSION_REVOKED"}
	}
	if in.GrantRevoked {
		return RevocationDecision{Revoked: true, Reason: "GRANT_REVOKED"}
	}
	if in.JTIRevoked {
		return RevocationDecision{Revoked: true, Reason: "TOKEN_REVOKED"}
	}
	return RevocationDecision{Revoked: false}
}

// CloudEvent adheres to Rule 16 CloudEvents 1.0 specification for outbound revocation events.
type CloudEvent struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Time            string         `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	Traceparent     string         `json:"traceparent"`
	Data            map[string]any `json:"data"`
}

func NewRevocationCloudEvent(eventType, traceparent string, now time.Time, data map[string]any) CloudEvent {
	return CloudEvent{
		SpecVersion:     "1.0",
		ID:              uuidv7.MustNew(),
		Source:          "urn:service:agent-delegation-broker",
		Type:            eventType,
		Time:            now.UTC().Format(time.RFC3339Nano),
		DataContentType: "application/json",
		Traceparent:     traceparent,
		Data:            data,
	}
}

// ComputeWebhookSignature computes hex HMAC-SHA256 over "<timestamp>.<rawBody>" (Rule 16).
func ComputeWebhookSignature(secret string, timestampUnix int64, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", timestampUnix)))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySignedWebhook enforces constant-time HMAC-SHA256 verification over raw bytes and a 5-minute replay window (Rule 16).
func VerifySignedWebhook(secret string, timestampUnix int64, providedHexSig string, rawBody []byte, now time.Time) *domainerrors.DomainError {
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(providedHexSig) == "" {
		return domainerrors.Unauthorized("WEBHOOK_SIGNATURE_INVALID", "Missing webhook signature or secret")
	}

	diff := math.Abs(float64(now.UTC().Unix() - timestampUnix))
	if diff > WebhookReplayWindowSeconds {
		return domainerrors.Unauthorized("WEBHOOK_TIMESTAMP_EXPIRED", "Webhook timestamp exceeds 300-second replay window")
	}

	expectedHex := ComputeWebhookSignature(secret, timestampUnix, rawBody)
	expectedBytes, err1 := hex.DecodeString(expectedHex)
	providedBytes, err2 := hex.DecodeString(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(providedHexSig)), "sha256="))
	if err1 != nil || err2 != nil || len(expectedBytes) != len(providedBytes) {
		return domainerrors.Unauthorized("WEBHOOK_SIGNATURE_INVALID", "Malformed webhook HMAC signature")
	}
	if subtle.ConstantTimeCompare(expectedBytes, providedBytes) != 1 {
		return domainerrors.Unauthorized("WEBHOOK_SIGNATURE_INVALID", "Webhook HMAC signature verification failed")
	}
	return nil
}

// ==============================================================================
// OIDC Back-Channel Logout 1.0 (`logout_token`) & OpenID SSF/CAEP 1.0 SET (RFC 8417)
// ==============================================================================

type eventJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type VerifiedLogoutToken struct {
	JTI string
	Iss string
	Sub string
	Sid string
}

// VerifyBackChannelLogoutToken validates an OIDC Back-Channel Logout 1.0 Ed25519 logout_token.
// Per OIDC BCL 1.0 §2.4: `nonce` MUST NOT be present, and `events` MUST include the backchannel-logout URI.
func VerifyBackChannelLogoutToken(
	rawJWT, expectedIssuer, expectedClientID string,
	jwks map[string]ed25519.PublicKey,
	now time.Time,
) (*VerifiedLogoutToken, *domainerrors.DomainError) {
	payload, domErr := verifyEdDSAEventJWT(rawJWT, jwks, "")
	if domErr != nil {
		return nil, domErr
	}

	var claims struct {
		Iss    string         `json:"iss"`
		Aud    string         `json:"aud"`
		Sub    string         `json:"sub"`
		Sid    string         `json:"sid"`
		Jti    string         `json:"jti"`
		Iat    int64          `json:"iat"`
		Nonce  string         `json:"nonce"`
		Events map[string]any `json:"events"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_INVALID", "Malformed logout_token JSON payload")
	}

	// OIDC BCL 1.0 §2.4: Presence of nonce MUST cause rejection (prevents ID token confusion)
	if claims.Nonce != "" {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_INVALID", "logout_token MUST NOT contain a nonce claim (OIDC BCL 1.0)")
	}
	if claims.Iss != expectedIssuer || claims.Aud != expectedClientID {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_INVALID", "logout_token iss or aud mismatch")
	}
	if strings.TrimSpace(claims.Jti) == "" || (strings.TrimSpace(claims.Sid) == "" && strings.TrimSpace(claims.Sub) == "") {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_INVALID", "logout_token requires jti and either sid or sub")
	}
	if _, hasEvent := claims.Events[EventTypeBackChannelLogout]; !hasEvent {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_INVALID", "logout_token missing backchannel-logout events claim")
	}
	if math.Abs(float64(now.UTC().Unix()-claims.Iat)) > 300 {
		return nil, domainerrors.Unauthorized("LOGOUT_TOKEN_EXPIRED", "logout_token iat outside 5-minute window")
	}

	return &VerifiedLogoutToken{
		JTI: claims.Jti,
		Iss: claims.Iss,
		Sub: claims.Sub,
		Sid: claims.Sid,
	}, nil
}

type VerifiedSecurityEventToken struct {
	JTI        string
	Iss        string
	EventType  string
	SubjectSub string
	SessionID  string
}

// VerifySecurityEventToken validates an OpenID SSF 1.0 / CAEP 1.0 Security Event Token (RFC 8417, `typ: secevent+jwt`).
func VerifySecurityEventToken(
	rawSET, expectedIssuer, expectedAudience string,
	jwks map[string]ed25519.PublicKey,
	now time.Time,
) (*VerifiedSecurityEventToken, *domainerrors.DomainError) {
	payload, domErr := verifyEdDSAEventJWT(rawSET, jwks, "secevent+jwt")
	if domErr != nil {
		return nil, domErr
	}

	var claims struct {
		Iss    string                     `json:"iss"`
		Aud    string                     `json:"aud"`
		Jti    string                     `json:"jti"`
		Iat    int64                      `json:"iat"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, domainerrors.Unauthorized("SET_INVALID", "Malformed Security Event Token JSON")
	}
	if claims.Iss != expectedIssuer || claims.Aud != expectedAudience || strings.TrimSpace(claims.Jti) == "" {
		return nil, domainerrors.Unauthorized("SET_INVALID", "SET issuer, audience, or jti invalid")
	}
	if math.Abs(float64(now.UTC().Unix()-claims.Iat)) > 300 {
		return nil, domainerrors.Unauthorized("SET_EXPIRED", "SET iat outside acceptable 5-minute window")
	}

	supportedTypes := []string{EventTypeCaepSessionRevoke, EventTypeCaepCredChange, EventTypeRiscAcctDisabled}
	for _, eventURI := range supportedTypes {
		rawEventBody, ok := claims.Events[eventURI]
		if !ok {
			continue
		}
		var body struct {
			Subject struct {
				Format string `json:"format"`
				Sub    string `json:"sub"`
				Email  string `json:"email"`
				Sid    string `json:"sid"`
			} `json:"subject"`
		}
		if err := json.Unmarshal(rawEventBody, &body); err != nil {
			return nil, domainerrors.Unauthorized("SET_INVALID", "Malformed CAEP/RISC event subject block")
		}
		sub := body.Subject.Sub
		if sub == "" {
			sub = body.Subject.Email
		}
		if sub == "" && body.Subject.Sid == "" {
			return nil, domainerrors.Unauthorized("SET_INVALID", "SET event subject missing sub/email and sid")
		}
		return &VerifiedSecurityEventToken{
			JTI:        claims.Jti,
			Iss:        claims.Iss,
			EventType:  eventURI,
			SubjectSub: sub,
			SessionID:  body.Subject.Sid,
		}, nil
	}

	return nil, domainerrors.New("SET_UNSUPPORTED_EVENT", "Unsupported Security Event Type", http.StatusUnprocessableEntity, "SET does not contain a supported CAEP/RISC revocation event", nil)
}

func verifyEdDSAEventJWT(rawJWT string, jwks map[string]ed25519.PublicKey, requiredTyp string) ([]byte, *domainerrors.DomainError) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Malformed event JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Invalid event JWT header encoding")
	}
	var hdr eventJWTHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "EdDSA" || hdr.Kid == "" {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Event JWT must use EdDSA and include kid")
	}
	if requiredTyp != "" && !strings.EqualFold(hdr.Typ, requiredTyp) {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", fmt.Sprintf("Event JWT typ must be '%s'", requiredTyp))
	}
	pubKey, ok := jwks[hdr.Kid]
	if !ok {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Unknown signing key kid for event JWT")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Invalid event JWT signature format")
	}
	if !ed25519.Verify(pubKey, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Event JWT signature verification failed")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, domainerrors.Unauthorized("EVENT_JWT_INVALID", "Invalid event JWT payload encoding")
	}
	return payloadBytes, nil
}

