package application

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/domain"
	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
	"github.com/enterprise/agent-delegation-broker/internal/shared/uuidv7"
)

const (
	samlRequestTTL             = 10 * time.Minute
	replayNamespaceSamlAssert  = "saml_assertion_id"
	minSamlAssertionReplayTTL  = 15 * time.Minute
)

type SamlBridgeHandler struct {
	stateStore  AuthStateStorePort
	replayCache ReplayCachePort
	sessionRepo UserSessionRepositoryPort
	nowFn       func() time.Time
}

func NewSamlBridgeHandler(
	stateStore AuthStateStorePort,
	replayCache ReplayCachePort,
	sessionRepo UserSessionRepositoryPort,
	nowFn func() time.Time,
) *SamlBridgeHandler {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &SamlBridgeHandler{
		stateStore:  stateStore,
		replayCache: replayCache,
		sessionRepo: sessionRepo,
		nowFn:       nowFn,
	}
}

type InitiateSamlLoginOutput struct {
	RequestID  string
	SSOURL     string
	RelayState string
}

func (h *SamlBridgeHandler) InitiateSamlLogin(
	ctx context.Context,
	conn SamlConnectionConfig,
	relayState string,
) (*InitiateSamlLoginOutput, error) {
	reqID, err := uuidv7.New()
	if err != nil {
		return nil, err
	}
	samlReqID := "id_" + strings.ReplaceAll(reqID, "-", "")

	now := h.nowFn().UTC()
	state := domain.SamlAuthnRequestState{
		RequestID:       samlReqID,
		TenantID:        conn.TenantID,
		IdPConnectionID: conn.ID,
		ExpectedIssuer:  conn.IssuerURL,
		RelayState:      relayState,
		ExpiresAt:       now.Add(samlRequestTTL),
	}
	if err := h.stateStore.SaveSamlRequest(ctx, state); err != nil {
		return nil, fmt.Errorf("save saml authn request state: %w", err)
	}

	return &InitiateSamlLoginOutput{
		RequestID:  samlReqID,
		SSOURL:     conn.SSOURL,
		RelayState: relayState,
	}, nil
}

type ConsumeSamlAssertionInput struct {
	Connection      SamlConnectionConfig
	SAMLResponseB64 string
	ExpectedReqID   string
}

// ConsumeSamlAssertion decodes SAMLResponse, enforces XXE + XSW + XMLDSig + replay protection,
// consumes the SP AuthnRequest ID, and creates a verified UserSession bound to SessionIndex.
func (h *SamlBridgeHandler) ConsumeSamlAssertion(
	ctx context.Context,
	in ConsumeSamlAssertionInput,
) (*domain.UserSession, *domainerrors.DomainError, error) {
	rawXML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.SAMLResponseB64))
	if err != nil || len(rawXML) == 0 {
		return nil, domainerrors.Unauthorized("SAML_INVALID_ENCODING", "SAMLResponse must be valid base64 XML"), nil
	}

	now := h.nowFn().UTC()
	if strings.TrimSpace(in.ExpectedReqID) == "" {
		return nil, domainerrors.Unauthorized("SAML_UNSOLICITED_REJECTED", "IdP-initiated unsolicited SAML responses are disabled; SP AuthnRequest required"), nil
	}

	reqState, found, err := h.stateStore.ConsumeSamlRequest(ctx, in.ExpectedReqID, now)
	if err != nil {
		return nil, nil, fmt.Errorf("consume saml request state: %w", err)
	}
	if !found || reqState.TenantID != in.Connection.TenantID || reqState.IdPConnectionID != in.Connection.ID {
		return nil, domainerrors.Unauthorized("SAML_REQUEST_INVALID", "SAML AuthnRequest state is invalid, expired, or already consumed"), nil
	}

	verified, verifyErr := domain.VerifySAMLResponse(rawXML, domain.SAMLVerifyConfig{
		ExpectedIssuer:     in.Connection.IssuerURL,
		ExpectedAudience:   in.Connection.SPEntityID,
		ExpectedInResponse: reqState.RequestID,
		IdPCertificate:     in.Connection.IdPCertificate,
		Now:                now,
	})
	if verifyErr != nil {
		return nil, verifyErr, nil
	}

	// Single-use Assertion ID replay guard (TTL >= NotOnOrAfter + skew)
	replayTTL := verified.NotOnOrAfter.Sub(now) + 2*domain.SAMLClockSkew
	if replayTTL < minSamlAssertionReplayTTL {
		replayTTL = minSamlAssertionReplayTTL
	}
	claimed, err := h.replayCache.ClaimOnce(ctx, replayNamespaceSamlAssert, in.Connection.TenantID+":"+verified.AssertionID, replayTTL)
	if err != nil {
		return nil, nil, fmt.Errorf("claim saml assertion id: %w", err)
	}
	if !claimed {
		return nil, domainerrors.Unauthorized("REPLAY_DETECTED", "SAML Assertion ID replay detected"), nil
	}

	sessionID, err := uuidv7.New()
	if err != nil {
		return nil, nil, err
	}

	session := &domain.UserSession{
		ID:              sessionID,
		TenantID:        in.Connection.TenantID,
		IdPConnectionID: in.Connection.ID,
		Protocol:        domain.ProtocolSAML2,
		ExternalSub:     verified.SubjectSub,
		IdPSessionIndex: verified.SessionIndex,
		GrantedScopes:   verified.Scopes,
		Status:          domain.SessionStatusActive,
		ExpiresAt:       now.Add(defaultSessionTTL),
		Version:         1,
	}

	if err := h.sessionRepo.Save(ctx, session); err != nil {
		return nil, nil, fmt.Errorf("save saml user session: %w", err)
	}

	return session, nil, nil
}

