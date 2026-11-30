package envelopecrypto_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	envelopecrypto "github.com/enterprise/agent-delegation-broker/internal/shared/crypto"
)

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestEnvelopeCipher_EncryptDecryptRotationAndAADBinding(t *testing.T) {
	// 1. ARRANGE
	keyV1 := randomHexKey(t)
	keyV2 := randomHexKey(t)
	cipherV1, err := envelopecrypto.NewEnvelopeCipher("v1", map[string]string{"v1": keyV1})
	if err != nil {
		t.Fatalf("NewEnvelopeCipher v1: %v", err)
	}
	aadTenantA := "tenant-a:signing_key"
	secret := `{"kty":"OKP","crv":"Ed25519","d":"secret-key-material"}`

	// 2. ACT
	enc1, err := cipherV1.Encrypt(secret, aadTenantA)
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	enc2, err := cipherV1.Encrypt(secret, aadTenantA)
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}
	plain, err := cipherV1.Decrypt(enc1, aadTenantA)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	// Cross-tenant ciphertext transplant attack (wrong AAD)
	_, transplantErr := cipherV1.Decrypt(enc1, "tenant-b:signing_key")

	// Key rotation: v2 decrypts legacy v1 and encrypts new envelopes with v2
	cipherV2, err := envelopecrypto.NewEnvelopeCipher("v2", map[string]string{"v1": keyV1, "v2": keyV2})
	if err != nil {
		t.Fatalf("NewEnvelopeCipher v2: %v", err)
	}
	legacyPlain, err := cipherV2.Decrypt(enc1, aadTenantA)
	if err != nil {
		t.Fatalf("Decrypt legacy with rotated ring: %v", err)
	}
	freshEnc, err := cipherV2.Encrypt("fresh-idp-secret", aadTenantA)
	if err != nil {
		t.Fatalf("Encrypt v2: %v", err)
	}

	// 3. ASSERT
	if enc1 == enc2 {
		t.Fatalf("expected unique random nonce per encryption call")
	}
	if !strings.HasPrefix(enc1, "v1:") || !strings.HasPrefix(freshEnc, "v2:") {
		t.Fatalf("unexpected envelope version prefixes: %s | %s", enc1, freshEnc)
	}
	if plain != secret || legacyPlain != secret {
		t.Fatalf("decrypted plaintext mismatch")
	}
	if !errors.Is(transplantErr, envelopecrypto.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on AAD mismatch, got %v", transplantErr)
	}
}

func TestEnvelopeCipher_RejectsInvalidConfigsAndTampering(t *testing.T) {
	// 1. ARRANGE
	keyV1 := randomHexKey(t)
	cipherV1, _ := envelopecrypto.NewEnvelopeCipher("v1", map[string]string{"v1": keyV1})
	enc, _ := cipherV1.Encrypt("hello", "aad")

	// 2. ACT & 3. ASSERT
	if _, err := envelopecrypto.NewEnvelopeCipher("v1", map[string]string{"v1": "short"}); err == nil {
		t.Fatalf("expected error for invalid key length")
	}
	if _, err := envelopecrypto.NewEnvelopeCipher("v2", map[string]string{"v1": keyV1}); err == nil {
		t.Fatalf("expected error for missing active version")
	}
	if _, err := cipherV1.Encrypt("hello", "   "); !errors.Is(err, envelopecrypto.ErrEmptyAAD) {
		t.Fatalf("expected ErrEmptyAAD, got %v", err)
	}
	if _, err := cipherV1.Decrypt("malformed:only", "aad"); !errors.Is(err, envelopecrypto.ErrMalformedEnvelope) {
		t.Fatalf("expected ErrMalformedEnvelope, got %v", err)
	}
	if _, err := cipherV1.Decrypt(strings.Replace(enc, "v1:", "v99:", 1), "aad"); !errors.Is(err, envelopecrypto.ErrUnknownVersion) {
		t.Fatalf("expected ErrUnknownVersion, got %v", err)
	}
	tampered := enc[:len(enc)-2] + "AA"
	if _, err := cipherV1.Decrypt(tampered, "aad"); !errors.Is(err, envelopecrypto.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for tampered ciphertext, got %v", err)
	}
}

