package domain

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

const (
	MinTokenTTLSeconds       = 10
	MaxTokenTTLSeconds       = 300
	MaxDelegationChainDepth  = 2
)

type DelegationGrantStatus string

const (
	GrantStatusActive        DelegationGrantStatus = "ACTIVE"
	GrantStatusRevoked       DelegationGrantStatus = "REVOKED"
	GrantStatusAutoSuspended DelegationGrantStatus = "AUTO_SUSPENDED"
	GrantStatusExpired       DelegationGrantStatus = "EXPIRED"
)

// ActorClaimNode represents the RFC 8693 `act` nested delegation chain inside a JWT.
type ActorClaimNode struct {
	Sub             string          `json:"sub"`
	ClientID        string          `json:"client_id"`
	DelegationDepth int             `json:"delegation_depth"`
	Act             *ActorClaimNode `json:"act,omitempty"`
}

type HitlApprovalSnapshot struct {
	ID                string
	DelegationGrantID string
	HighRiskScopes    []string
	Status            string // PENDING, APPROVED, DENIED, CONSUMED, EXPIRED
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
}

type DelegationGrantRevokedEvent struct {
	EventType string
	GrantID   string
	TenantID  string
	Reason    string
	RevokedAt time.Time
}

type SubDelegationContext struct {
	ChildAgentClientID   string
	ParentTokenExpiresAt time.Time
	ParentActorChain     ActorClaimNode
}

type MintTokenRequestInput struct {
	Now                  time.Time
	RequestedTTLSeconds  int
	RequestedAudience    string
	RequestedScopes      []string
	UserSessionActive    bool
	UserSessionScopes    []string
	AgentMaxScopes       []string
	AgentRequireDPoP     bool
	TenantAllowedScopes  []string
	TenantHighRiskScopes []string
	DPoPJKT              string
	HitlApproval         *HitlApprovalSnapshot
	SubDelegation        *SubDelegationContext
}

type AuthorizedTokenSpec struct {
	TenantID               string
	GrantID                string
	UserSessionID          string
	SubjectSub             string
	Audience               string
	Scopes                 []string
	HighRiskScopes         []string
	IssuedAt               time.Time
	ExpiresAt              time.Time
	EffectiveTTLSeconds    int
	ActorChain             ActorClaimNode
	DPoPJKT                string
	ConsumedHitlApprovalID string
}

// DelegationGrant is a Rich Domain Entity enforcing all delegation invariants (Rule 03).
type DelegationGrant struct {
	ID                 string
	TenantID           string
	UserSessionID      string
	SubjectSub         string
	AgentID            string
	AgentClientID      string
	ParentGrantID      string
	ChainDepth         int
	AllowSubDelegation bool
	DelegatedScopes    []string
	TargetAudience     string
	Status             DelegationGrantStatus
	ExpiresAt          time.Time
	RevokedAt          *time.Time
	RevocationReason   string
	Version            int

	domainEvents []DelegationGrantRevokedEvent
}

func (g *DelegationGrant) PullDomainEvents() []DelegationGrantRevokedEvent {
	out := make([]DelegationGrantRevokedEvent, len(g.domainEvents))
	copy(out, g.domainEvents)
	g.domainEvents = nil
	return out
}

func (g *DelegationGrant) EvaluateTokenMint(in MintTokenRequestInput) (*AuthorizedTokenSpec, *domainerrors.DomainError) {
	if !in.UserSessionActive {
		return nil, domainerrors.Unauthorized("SESSION_NOT_ACTIVE", "Parent enterprise SSO session is no longer active")
	}

	if g.Status != GrantStatusActive {
		return nil, domainerrors.Forbidden(
			"GRANT_NOT_ACTIVE",
			fmt.Sprintf("Delegation grant is '%s' and cannot mint tokens", g.Status),
			map[string]any{"grant_status": string(g.Status)},
		)
	}

	if !in.Now.Before(g.ExpiresAt) {
		return nil, domainerrors.Forbidden("GRANT_EXPIRED", "Delegation grant has expired", nil)
	}

	if in.RequestedTTLSeconds < MinTokenTTLSeconds || in.RequestedTTLSeconds > MaxTokenTTLSeconds {
		return nil, domainerrors.New(
			"INVALID_TOKEN_TTL",
			"Invalid Token TTL",
			http.StatusUnprocessableEntity,
			fmt.Sprintf("Token TTL must be between %d and %d seconds", MinTokenTTLSeconds, MaxTokenTTLSeconds),
			map[string]any{
				"requested_ttl_seconds": in.RequestedTTLSeconds,
				"max_ttl_seconds":       MaxTokenTTLSeconds,
			},
		)
	}

	if in.RequestedAudience != g.TargetAudience {
		return nil, domainerrors.Forbidden(
			"AUDIENCE_MISMATCH",
			"Requested resource audience does not match this delegation grant boundary",
			map[string]any{"expected_audience": g.TargetAudience},
		)
	}

	if in.AgentRequireDPoP && strings.TrimSpace(in.DPoPJKT) == "" {
		return nil, domainerrors.Unauthorized(
			"DPOP_PROOF_REQUIRED",
			"This agent policy mandates sender-constrained DPoP proof (RFC 9449)",
		)
	}

	candidateExpiry := in.Now.Add(time.Duration(in.RequestedTTLSeconds) * time.Second)
	var actorChain ActorClaimNode

	if in.SubDelegation != nil {
		if !g.AllowSubDelegation {
			return nil, domainerrors.Forbidden(
				"SUB_DELEGATION_FORBIDDEN",
				"This delegation grant prohibits sub-delegation to downstream agents",
				nil,
			)
		}

		nextDepth := in.SubDelegation.ParentActorChain.DelegationDepth + 1
		if nextDepth > MaxDelegationChainDepth {
			return nil, domainerrors.Forbidden(
				"MAX_CHAIN_DEPTH_EXCEEDED",
				fmt.Sprintf("Delegation chain depth %d exceeds maximum allowed depth (%d)", nextDepth, MaxDelegationChainDepth),
				nil,
			)
		}

		if !in.SubDelegation.ParentTokenExpiresAt.After(in.Now) {
			return nil, domainerrors.Unauthorized(
				"PARENT_TOKEN_EXPIRED",
				"Parent agent token has already expired and cannot be sub-delegated",
			)
		}

		// CRITICAL INVARIANT: Sub-delegation NEVER extends expiry beyond parent token!
		if in.SubDelegation.ParentTokenExpiresAt.Before(candidateExpiry) {
			candidateExpiry = in.SubDelegation.ParentTokenExpiresAt
		}

		parentCopy := in.SubDelegation.ParentActorChain
		actorChain = ActorClaimNode{
			Sub:             "agent:" + in.SubDelegation.ChildAgentClientID,
			ClientID:        in.SubDelegation.ChildAgentClientID,
			DelegationDepth: nextDepth,
			Act:             &parentCopy,
		}
	} else {
		actorChain = ActorClaimNode{
			Sub:             "agent:" + g.AgentClientID,
			ClientID:        g.AgentClientID,
			DelegationDepth: g.ChainDepth,
		}
	}

	// Clamp to grant expiry
	finalExpiry := candidateExpiry
	if g.ExpiresAt.Before(finalExpiry) {
		finalExpiry = g.ExpiresAt
	}

	effectiveTTL := int(finalExpiry.Sub(in.Now).Seconds())
	if effectiveTTL < MinTokenTTLSeconds {
		return nil, domainerrors.Forbidden(
			"GRANT_EXPIRED",
			fmt.Sprintf("Remaining lifetime (%ds) is below minimum usable TTL (%ds)", effectiveTTL, MinTokenTTLSeconds),
			nil,
		)
	}

	attenuation, scopeErr := AttenuateScopes(ScopeAttenuationInput{
		UserSessionScopes:      in.UserSessionScopes,
		AgentMaxScopes:         in.AgentMaxScopes,
		TenantAllowedScopes:    in.TenantAllowedScopes,
		GrantDelegatedScopes:   g.DelegatedScopes,
		RequestedScopes:        in.RequestedScopes,
		HighRiskScopePolicy:    in.TenantHighRiskScopes,
		AllowSilentAttenuation: false,
	})
	if scopeErr != nil {
		return nil, scopeErr
	}

	// HITL Step-Up Gate for HIGH_RISK scopes (OWASP LLM06:2025 / ASI02:2026)
	var consumedApprovalID string
	if len(attenuation.HighRiskScopes) > 0 {
		if in.HitlApproval == nil {
			return nil, domainerrors.Forbidden(
				"HITL_APPROVAL_REQUIRED",
				fmt.Sprintf("Explicit Human-in-the-Loop approval is required for high-risk scopes: %s", strings.Join(attenuation.HighRiskScopes, ", ")),
				map[string]any{"high_risk_scopes": attenuation.HighRiskScopes},
			)
		}

		approvedSet := toNormalizedSet(in.HitlApproval.HighRiskScopes)
		allCovered := true
		for _, hr := range attenuation.HighRiskScopes {
			if _, ok := approvedSet[hr]; !ok {
				allCovered = false
				break
			}
		}

		if in.HitlApproval.DelegationGrantID != g.ID ||
			in.HitlApproval.Status != "APPROVED" ||
			in.HitlApproval.ConsumedAt != nil ||
			!in.HitlApproval.ExpiresAt.After(in.Now) ||
			!allCovered {
			return nil, domainerrors.Forbidden(
				"HITL_APPROVAL_INVALID",
				"Provided HITL approval is invalid, expired, already consumed, or does not cover all requested high-risk scopes",
				map[string]any{"approval_id": in.HitlApproval.ID, "approval_status": in.HitlApproval.Status},
			)
		}
		consumedApprovalID = in.HitlApproval.ID
	}

	issuedAt := in.Now.UTC()
	return &AuthorizedTokenSpec{
		TenantID:               g.TenantID,
		GrantID:                g.ID,
		UserSessionID:          g.UserSessionID,
		SubjectSub:             g.SubjectSub,
		Audience:               g.TargetAudience,
		Scopes:                 attenuation.EffectiveScopes,
		HighRiskScopes:         attenuation.HighRiskScopes,
		IssuedAt:               issuedAt,
		ExpiresAt:              issuedAt.Add(time.Duration(effectiveTTL) * time.Second),
		EffectiveTTLSeconds:    effectiveTTL,
		ActorChain:             actorChain,
		DPoPJKT:                strings.TrimSpace(in.DPoPJKT),
		ConsumedHitlApprovalID: consumedApprovalID,
	}, nil
}

func (g *DelegationGrant) Revoke(reason string, now time.Time, mode DelegationGrantStatus) *domainerrors.DomainError {
	if g.Status == GrantStatusRevoked {
		return domainerrors.Conflict("GRANT_ALREADY_REVOKED", "Delegation grant is already revoked")
	}
	if mode != GrantStatusRevoked && mode != GrantStatusAutoSuspended {
		mode = GrantStatusRevoked
	}

	ts := now.UTC()
	g.Status = mode
	g.RevokedAt = &ts
	g.RevocationReason = reason
	g.Version++

	g.domainEvents = append(g.domainEvents, DelegationGrantRevokedEvent{
		EventType: "com.broker.delegation.revoked.v1",
		GrantID:   g.ID,
		TenantID:  g.TenantID,
		Reason:    reason,
		RevokedAt: ts,
	})
	return nil
}

