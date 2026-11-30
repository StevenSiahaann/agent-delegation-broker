package uuidv7

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// New generates an RFC 9562 time-ordered UUIDv7 for optimal PostgreSQL 18 B-Tree locality.
func New() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate uuidv7: %w", err)
	}
	return id.String(), nil
}

// MustNew generates a UUIDv7 and panics only if the OS CSPRNG fails catastrophically.
func MustNew() string {
	id, err := New()
	if err != nil {
		panic(err)
	}
	return id
}

// IsValid verifies both canonical UUID syntax and RFC 9562 version 7 + RFC 4122 variant bits.
func IsValid(raw string) bool {
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return false
	}
	return parsed.Version() == 7 && parsed.Variant() == uuid.RFC4122
}

// ExtractTimestamp extracts the 48-bit Unix millisecond UTC timestamp embedded in a UUIDv7.
func ExtractTimestamp(raw string) (time.Time, bool) {
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed.Version() != 7 || parsed.Variant() != uuid.RFC4122 {
		return time.Time{}, false
	}
	var buf [8]byte
	copy(buf[2:], parsed[:6])
	ms := int64(binary.BigEndian.Uint64(buf[:]))
	return time.UnixMilli(ms).UTC(), true
}

