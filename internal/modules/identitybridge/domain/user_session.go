package domain

import (
	"slices"
	"strings"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

type FederationProtocol string

const (
	ProtocolOIDC  FederationProtocol = "OIDC"
	ProtocolSAML2 FederationProtocol = "SAML2"
)

type UserSessionStatus string

const (
	SessionStatusActive  UserSessionStatus = "ACTIVE"
	SessionStatusRevoked UserSessionStatus = "REVOKED"
	SessionStatusExpired UserSessionStatus = "EXPIRED"
)

type UserSessionRevokedEvent struct {
	EventType       string
	SessionID       string
	TenantID        string
	ExternalSub     string
	IdPSessionIndex string
	Reason          string
	RevokedAt       time.Time
}

// UserSession is a Rich Domain Entity representing an authenticated Enterprise SSO human session.
type UserSession struct {
	ID              string
	TenantID        string
	IdPConnectionID string
	Protocol        FederationProtocol
	ExternalSub     string
	IdPSessionIndex string
	GrantedScopes   []string
	Status          UserSessionStatus
	ExpiresAt       time.Time
	RevokedAt       *time.Time
	RevocationReason string
	Version         int

	domainEvents []UserSessionRevokedEvent
}

func (s *UserSession) IsActive(now time.Time) bool {
	return s.Status == SessionStatusActive && now.Before(s.ExpiresAt)
}

func (s *UserSession) HasScope(scope string) bool {
	target := strings.ToLower(strings.TrimSpace(scope))
	for _, granted := range s.GrantedScopes {
		if strings.ToLower(strings.TrimSpace(granted)) == target {
			return true
		}
	}
	return false
}

func (s *UserSession) PullDomainEvents() []UserSessionRevokedEvent {
	out := make([]UserSessionRevokedEvent, len(s.domainEvents))
	copy(out, s.domainEvents)
	s.domainEvents = nil
	return out
}

func (s *UserSession) Revoke(reason string, now time.Time) *domainerrors.DomainError {
	if s.Status == SessionStatusRevoked {
		return domainerrors.Conflict("SESSION_ALREADY_REVOKED", "User SSO session is already revoked")
	}

	ts := now.UTC()
	s.Status = SessionStatusRevoked
	s.RevokedAt = &ts
	s.RevocationReason = reason
	s.Version++

	s.domainEvents = append(s.domainEvents, UserSessionRevokedEvent{
		EventType:       "com.broker.session.revoked.v1",
		SessionID:       s.ID,
		TenantID:        s.TenantID,
		ExternalSub:     s.ExternalSub,
		IdPSessionIndex: s.IdPSessionIndex,
		Reason:          reason,
		RevokedAt:       ts,
	})
	return nil
}

// NormalizeScopes deduplicates, lowercases, and sorts IdP-granted scopes while stripping wildcards.
func NormalizeScopes(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		clean := strings.ToLower(strings.TrimSpace(s))
		if clean == "" || strings.Contains(clean, "*") {
			continue
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out
}

