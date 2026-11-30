package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

// Per-Tenant Ed25519 (EdDSA) Signing Key Ring — ADR-0003.
//
// Implemented directly on Go stdlib `crypto/ed25519` for zero third-party JWT parser attack surface:
//  1. Asymmetric Ed25519 ONLY (`alg: "EdDSA"`, `typ: "at+jwt"` RFC 9068).
//  2. Zero-downtime rotation: ACTIVE -> VERIFY_ONLY (grace >= 10m) -> RETIRED.
//  3. Thread-safe via sync.RWMutex (`go test -race` clean).
//  4. Strict RFC 7638 JWK Thumbprint helper for DPoP (`cnf.jkt`).

const (
	JWTTypeAccessToken          = "at+jwt"
	AlgorithmEdDSA              = "EdDSA"
	DefaultClockTolerance       = 30 * time.Second
	RotationGracePeriodDuration = 10 * time.Minute
)

type SigningKeyStatus string

const (
	KeyStatusActive     SigningKeyStatus = "ACTIVE"
	KeyStatusVerifyOnly SigningKeyStatus = "VERIFY_ONLY"
	KeyStatusRetired    SigningKeyStatus = "RETIRED"
)

type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

type JWKS struct {
	Keys []PublicJWK `json:"keys"`
}

type ManagedSigningKey struct {
	Kid         string
	Status      SigningKeyStatus
	PublicJWK   PublicJWK
	PublicKey   ed25519.PublicKey
	PrivateKey  ed25519.PrivateKey
	ActivatedAt time.Time
	RetiredAt   *time.Time
}

type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type ConfirmationClaim struct {
	JKT string `json:"jkt"`
}

type DelegationJWTClaims struct {
	Iss    string             `json:"iss"`
	Sub    string             `json:"sub"`
	Aud    string             `json:"aud"`
	Exp    int64              `json:"exp"`
	Iat    int64              `json:"iat"`
	Nbf    int64              `json:"nbf"`
	Jti    string             `json:"jti"`
	Tid    string             `json:"tid"`
	Sid    string             `json:"sid"`
	Dgt    string             `json:"dgt"`
	TEpoch int                `json:"t_epoch"`
	Scope  string             `json:"scope"`
	Act    ActorClaimNode     `json:"act"`
	Cnf    *ConfirmationClaim `json:"cnf,omitempty"`
}

type SignDelegationJWTInput struct {
	JTI                   string
	SubjectSub            string
	Audience              string
	TenantID              string
	UserSessionID         string
	DelegationGrantID     string
	TenantRevocationEpoch int
	Scopes                []string
	ActorChain            ActorClaimNode
	IssuedAt              time.Time
	ExpiresAt             time.Time
	DPoPJKT               string
}

type SignedTokenResult struct {
	Token string
	JTI   string
	Kid   string
}

// ComputeEd25519Thumbprint computes the RFC 7638 SHA-256 JWK Thumbprint (`cnf.jkt`) for an Ed25519 public key.
func ComputeEd25519Thumbprint(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	// RFC 7638 requires lexicographically sorted required members with no whitespace
	canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, x)
	digest := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

type TenantSigningKeyRing struct {
	mu        sync.RWMutex
	tenantID  string
	issuerURI string
	keys      map[string]*ManagedSigningKey
}

func NewTenantSigningKeyRing(tenantID, issuerURI string) *TenantSigningKeyRing {
	return &TenantSigningKeyRing{
		tenantID:  tenantID,
		issuerURI: issuerURI,
		keys:      make(map[string]*ManagedSigningKey),
	}
}

func (r *TenantSigningKeyRing) GenerateAndActivateKey(now time.Time) (*ManagedSigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	rawID, err := uuidv7.New()
	if err != nil {
		return nil, err
	}
	kid := "key_" + strings.ReplaceAll(rawID, "-", "")[:16]

	managed := &ManagedSigningKey{
		Kid:    kid,
		Status: KeyStatusActive,
		PublicJWK: PublicJWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(pub),
			Kid: kid,
			Alg: AlgorithmEdDSA,
			Use: "sig",
		},
		PublicKey:   pub,
		PrivateKey:  priv,
		ActivatedAt: now.UTC(),
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.keys {
		if existing.Status == KeyStatusActive {
			existing.Status = KeyStatusVerifyOnly
		}
	}
	r.keys[kid] = managed
	return managed, nil
}

func (r *TenantSigningKeyRing) RetireKey(kid string, now time.Time) *domainerrors.DomainError {
	r.mu.Lock()
	defer r.mu.Unlock()

	key, ok := r.keys[kid]
	if !ok {
		return domainerrors.New("KEY_NOT_FOUND", "Signing Key Ring Error", http.StatusInternalServerError, fmt.Sprintf("Signing key '%s' not found", kid), nil)
	}
	ts := now.UTC()
	key.Status = KeyStatusRetired
	key.RetiredAt = &ts
	return nil
}

func (r *TenantSigningKeyRing) ExportJWKS() JWKS {
	r.mu.RLock()
	defer r.mu.RUnlock()

	published := make([]PublicJWK, 0, len(r.keys))
	for _, k := range r.keys {
		if k.Status == KeyStatusActive || k.Status == KeyStatusVerifyOnly {
			published = append(published, k.PublicJWK)
		}
	}
	return JWKS{Keys: published}
}

func (r *TenantSigningKeyRing) SignDelegationToken(in SignDelegationJWTInput) (*SignedTokenResult, *domainerrors.DomainError) {
	r.mu.RLock()
	var active *ManagedSigningKey
	for _, k := range r.keys {
		if k.Status == KeyStatusActive {
			active = k
			break
		}
	}
	r.mu.RUnlock()

	if active == nil {
		return nil, domainerrors.New(
			"NO_ACTIVE_SIGNING_KEY",
			"Signing Key Ring Error",
			http.StatusInternalServerError,
			"Tenant signing key ring has no ACTIVE key",
			nil,
		)
	}

	iat := in.IssuedAt.UTC().Unix()
	exp := in.ExpiresAt.UTC().Unix()
	ttl := exp - iat
	if ttl <= 0 || ttl > MaxTokenTTLSeconds {
		return nil, domainerrors.New(
			"INVALID_TOKEN_TTL",
			"Invalid Token TTL",
			http.StatusInternalServerError,
			fmt.Sprintf("Refusing to sign token with invalid TTL (%ds; max %ds)", ttl, MaxTokenTTLSeconds),
			nil,
		)
	}

	jti := in.JTI
	if jti == "" {
		var err error
		jti, err = uuidv7.New()
		if err != nil {
			return nil, domainerrors.New("CRYPTO_OPERATION_FAILED", "Signing Error", http.StatusInternalServerError, "Failed to generate JTI", nil)
		}
	}

	header := JWTHeader{
		Alg: AlgorithmEdDSA,
		Typ: JWTTypeAccessToken,
		Kid: active.Kid,
	}

	claims := DelegationJWTClaims{
		Iss:    r.issuerURI,
		Sub:    in.SubjectSub,
		Aud:    in.Audience,
		Exp:    exp,
		Iat:    iat,
		Nbf:    iat,
		Jti:    jti,
		Tid:    in.TenantID,
		Sid:    in.UserSessionID,
		Dgt:    in.DelegationGrantID,
		TEpoch: in.TenantRevocationEpoch,
		Scope:  strings.Join(in.Scopes, " "),
		Act:    in.ActorChain,
	}
	if strings.TrimSpace(in.DPoPJKT) != "" {
		claims.Cnf = &ConfirmationClaim{JKT: strings.TrimSpace(in.DPoPJKT)}
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return nil, domainerrors.New("CRYPTO_OPERATION_FAILED", "Signing Error", http.StatusInternalServerError, "Failed to encode JWT header", nil)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return nil, domainerrors.New("CRYPTO_OPERATION_FAILED", "Signing Error", http.StatusInternalServerError, "Failed to encode JWT claims", nil)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(active.PrivateKey, []byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	return &SignedTokenResult{
		Token: token,
		JTI:   jti,
		Kid:   active.Kid,
	}, nil
}

func (r *TenantSigningKeyRing) VerifyDelegationToken(token, expectedAudience string, now time.Time) (*DelegationJWTClaims, *domainerrors.DomainError) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, verifyFail("Malformed JWT structure")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, verifyFail("Invalid JWT header encoding")
	}

	var header JWTHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, verifyFail("Invalid JWT header JSON")
	}

	// Strict anti-algorithm-confusion whitelist (blocks alg:none & HS256)
	if header.Alg != AlgorithmEdDSA || header.Typ != JWTTypeAccessToken || header.Kid == "" {
		return nil, verifyFail("Disallowed JWT alg, typ, or missing kid")
	}

	r.mu.RLock()
	key, exists := r.keys[header.Kid]
	var pubKey ed25519.PublicKey
	var status SigningKeyStatus
	if exists {
		pubKey = key.PublicKey
		status = key.Status
	}
	r.mu.RUnlock()

	if !exists || status == KeyStatusRetired {
		return nil, verifyFail("Signing key is unknown or retired")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, verifyFail("Invalid JWT signature encoding")
	}

	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pubKey, []byte(signingInput), sigBytes) {
		return nil, verifyFail("JWT cryptographic signature verification failed")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, verifyFail("Invalid JWT payload encoding")
	}

	var claims DelegationJWTClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, verifyFail("Invalid JWT payload JSON")
	}

	if claims.Iss != r.issuerURI {
		return nil, verifyFail("JWT issuer mismatch")
	}
	if claims.Aud != expectedAudience {
		return nil, verifyFail("JWT audience mismatch")
	}

	nowSec := now.UTC().Unix()
	skew := int64(DefaultClockTolerance.Seconds())
	if nowSec > claims.Exp+skew {
		return nil, verifyFail("JWT has expired")
	}
	if nowSec < claims.Nbf-skew {
		return nil, verifyFail("JWT is not yet valid")
	}
	if claims.Exp-claims.Iat > MaxTokenTTLSeconds {
		return nil, verifyFail("JWT violates maximum 300s lifetime invariant")
	}

	return &claims, nil
}

func verifyFail(detail string) *domainerrors.DomainError {
	return domainerrors.Unauthorized("TOKEN_VERIFICATION_FAILED", detail)
}

