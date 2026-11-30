package envelopecrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// EnvelopeCipher implements AES-256-GCM authenticated envelope encryption (Rule 01 A02 & Rule 14 Tier 4).
//
// Security Invariants:
//  1. Fresh 96-bit (12-byte) CSPRNG nonce per encryption call.
//  2. Mandatory Additional Authenticated Data (AAD) bound to tenant+purpose (e.g., "<tenantID>:signing_key")
//     to defeat cross-tenant ciphertext transplant attacks.
//  3. Versioned wire format: "<keyVersion>:<nonceB64Url>:<ciphertextAndTagB64Url>".
type EnvelopeCipher struct {
	activeVersion string
	keys          map[string][]byte
}

var (
	ErrInvalidKeyConfig = errors.New("invalid envelope encryption key configuration")
	ErrEmptyAAD         = errors.New("aad context is mandatory for envelope encryption")
	ErrMalformedEnvelope = errors.New("malformed envelope ciphertext format")
	ErrUnknownVersion   = errors.New("unknown envelope key version")
	ErrAuthFailed       = errors.New("envelope authentication tag verification failed")
)

func NewEnvelopeCipher(activeVersion string, hexKeys map[string]string) (*EnvelopeCipher, error) {
	version := strings.TrimSpace(activeVersion)
	if version == "" || strings.Contains(version, ":") {
		return nil, fmt.Errorf("%w: invalid active version", ErrInvalidKeyConfig)
	}

	keys := make(map[string][]byte, len(hexKeys))
	for ver, rawHex := range hexKeys {
		decoded, err := hex.DecodeString(rawHex)
		if err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("%w: key '%s' must be exactly 32 bytes (64 hex chars)", ErrInvalidKeyConfig, ver)
		}
		keys[ver] = decoded
	}

	if _, ok := keys[version]; !ok {
		return nil, fmt.Errorf("%w: active version '%s' missing from key ring", ErrInvalidKeyConfig, version)
	}

	return &EnvelopeCipher{
		activeVersion: version,
		keys:          keys,
	}, nil
}

func (c *EnvelopeCipher) Encrypt(plaintext, aad string) (string, error) {
	if strings.TrimSpace(aad) == "" {
		return "", ErrEmptyAAD
	}

	key := c.keys[c.activeVersion]
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, []byte(plaintext), []byte(aad))
	return strings.Join([]string{
		c.activeVersion,
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(sealed),
	}, ":"), nil
}

func (c *EnvelopeCipher) Decrypt(envelope, aad string) (string, error) {
	if strings.TrimSpace(aad) == "" {
		return "", ErrEmptyAAD
	}

	parts := strings.Split(envelope, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", ErrMalformedEnvelope
	}

	key, ok := c.keys[parts[0]]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownVersion, parts[0])
	}

	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrMalformedEnvelope
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", ErrMalformedEnvelope
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return "", ErrMalformedEnvelope
	}

	plaintext, err := gcm.Open(nil, nonce, sealed, []byte(aad))
	if err != nil {
		return "", ErrAuthFailed
	}

	return string(plaintext), nil
}

