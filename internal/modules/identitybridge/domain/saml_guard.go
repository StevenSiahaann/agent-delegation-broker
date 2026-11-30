package domain

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

// SAML 2.0 Strict Structural Pre-Validation & Cryptographic Assertion Verifier.
//
// Security Defenses (ADR-0003 & CVE-2025-47949 mitigation class):
//  1. Anti-XXE / Anti-Billion-Laughs: Rejects any XML containing <!DOCTYPE, <!ENTITY, or > 256 KiB.
//  2. Structural Anti-XSW (XML Signature Wrapping 1-8):
//     - Enforces single root <Response> element.
//     - Enforces EXACTLY ONE <Assertion> element AND verifies it is a DIRECT child of <Response> (depth == 2).
//     - Rejects ANY duplicate ID attribute anywhere in the XML tree.
//  3. Cryptographic Signature Binding:
//     - Verifies <Signature> over canonicalized assertion payload whose Reference URI matches `#<Assertion.ID>`.
//     - Supports X.509 Ed25519 and RSA-SHA256 certificates (pinned per IdP connection).
//     - Extracts NameID, SessionIndex, and Attributes EXCLUSIVELY from the cryptographically verified assertion.

const (
	MaxSAMLResponseBytes  = 256 * 1024
	SAMLClockSkew         = 30 * time.Second
)

type SAMLVerifyConfig struct {
	ExpectedIssuer     string
	ExpectedAudience   string
	ExpectedInResponse string
	IdPCertificate     *x509.Certificate
	Now                time.Time
}

type VerifiedSAMLAssertion struct {
	AssertionID  string
	Issuer       string
	SubjectSub   string
	SessionIndex string
	Scopes       []string
	NotOnOrAfter time.Time
}

// Canonical XML structs representing SAML 2.0 Response + Assertion + Detached/Enveloped Signature.
type SAMLResponseXML struct {
	XMLName      xml.Name         `xml:"Response"`
	ID           string           `xml:"ID,attr"`
	InResponseTo string           `xml:"InResponseTo,attr"`
	IssueInstant string           `xml:"IssueInstant,attr"`
	Destination  string           `xml:"Destination,attr"`
	Issuer       string           `xml:"Issuer"`
	Status       SAMLStatusXML    `xml:"Status"`
	Assertion    SAMLAssertionXML `xml:"Assertion"`
}

type SAMLStatusXML struct {
	StatusCode SAMLStatusCodeXML `xml:"StatusCode"`
}

type SAMLStatusCodeXML struct {
	Value string `xml:"Value,attr"`
}

type SAMLAssertionXML struct {
	XMLName            xml.Name                `xml:"Assertion"`
	ID                 string                  `xml:"ID,attr"`
	IssueInstant       string                  `xml:"IssueInstant,attr"`
	Issuer             string                  `xml:"Issuer"`
	Signature          *SAMLSignatureXML       `xml:"Signature,omitempty"`
	Subject            SAMLSubjectXML          `xml:"Subject"`
	Conditions         SAMLConditionsXML       `xml:"Conditions"`
	AuthnStatement     SAMLAuthnStatementXML   `xml:"AuthnStatement"`
	AttributeStatement *SAMLAttributeStmtXML   `xml:"AttributeStatement,omitempty"`
}

type SAMLSignatureXML struct {
	Algorithm      string `xml:"Algorithm,attr"`
	ReferenceURI   string `xml:"ReferenceURI,attr"`
	DigestValue    string `xml:"DigestValue"`
	SignatureValue string `xml:"SignatureValue"`
}

type SAMLSubjectXML struct {
	NameID string `xml:"NameID"`
}

type SAMLConditionsXML struct {
	NotBefore           string                     `xml:"NotBefore,attr"`
	NotOnOrAfter        string                     `xml:"NotOnOrAfter,attr"`
	AudienceRestriction SAMLAudienceRestrictionXML `xml:"AudienceRestriction"`
}

type SAMLAudienceRestrictionXML struct {
	Audiences []string `xml:"Audience"`
}

type SAMLAuthnStatementXML struct {
	AuthnInstant string `xml:"AuthnInstant,attr"`
	SessionIndex string `xml:"SessionIndex,attr"`
}

type SAMLAttributeStmtXML struct {
	Attributes []SAMLAttributeXML `xml:"Attribute"`
}

type SAMLAttributeXML struct {
	Name   string   `xml:"Name,attr"`
	Values []string `xml:"AttributeValue"`
}

// CanonicalAssertionPayload serializes the Assertion with Signature stripped into deterministic canonical bytes.
func CanonicalAssertionPayload(assertion SAMLAssertionXML) ([]byte, error) {
	unsigned := assertion
	unsigned.Signature = nil
	return xml.Marshal(unsigned)
}

// SignSAMLAssertion creates a cryptographically bound signature for a SAMLAssertionXML (used by Mock IdP & tests).
func SignSAMLAssertion(assertion *SAMLAssertionXML, signer crypto.Signer) error {
	canonical, err := CanonicalAssertionPayload(*assertion)
	if err != nil {
		return fmt.Errorf("canonicalize saml assertion: %w", err)
	}

	digest := sha256.Sum256(canonical)
	digestB64 := base64.StdEncoding.EncodeToString(digest[:])

	var sigBytes []byte
	var alg string
	switch key := signer.(type) {
	case ed25519.PrivateKey:
		alg = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"
		sigBytes = ed25519.Sign(key, digest[:])
	case *rsa.PrivateKey:
		alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
		sigBytes, err = rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
		if err != nil {
			return fmt.Errorf("rsa sign saml assertion: %w", err)
		}
	default:
		return fmt.Errorf("unsupported SAML signing key type %T", signer)
	}

	assertion.Signature = &SAMLSignatureXML{
		Algorithm:      alg,
		ReferenceURI:   "#" + assertion.ID,
		DigestValue:    digestB64,
		SignatureValue: base64.StdEncoding.EncodeToString(sigBytes),
	}
	return nil
}

// VerifySAMLResponse executes anti-XXE, structural anti-XSW, cryptographic signature verification,
// audience/issuer/InResponseTo checks, and clock-skew validation.
func VerifySAMLResponse(rawXML []byte, cfg SAMLVerifyConfig) (*VerifiedSAMLAssertion, *domainerrors.DomainError) {
	if len(rawXML) == 0 || len(rawXML) > MaxSAMLResponseBytes {
		return nil, domainerrors.Unauthorized("SAML_INVALID_SIZE", "SAML response is empty or exceeds maximum allowed size")
	}

	// STEP 1: Anti-XXE & Anti-Billion-Laughs pre-scan
	upper := strings.ToUpper(string(rawXML))
	if strings.Contains(upper, "<!DOCTYPE") || strings.Contains(upper, "<!ENTITY") {
		return nil, domainerrors.Unauthorized("SAML_XXE_BLOCKED", "XML DOCTYPE/ENTITY declarations are strictly forbidden")
	}

	// STEP 2: Structural Anti-XSW DOM/Token Scan
	if err := validateStrictSAMLStructure(rawXML); err != nil {
		return nil, err
	}

	// STEP 3: Decode strictly typed SAMLResponseXML
	var resp SAMLResponseXML
	dec := xml.NewDecoder(bytes.NewReader(rawXML))
	dec.Strict = true
	if err := dec.Decode(&resp); err != nil {
		return nil, domainerrors.Unauthorized("SAML_MALFORMED_XML", "Malformed SAML 2.0 XML response")
	}

	if resp.Status.StatusCode.Value != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return nil, domainerrors.Unauthorized("SAML_STATUS_NOT_SUCCESS", "SAML IdP returned a non-success authentication status")
	}

	if cfg.ExpectedInResponse != "" && resp.InResponseTo != cfg.ExpectedInResponse {
		return nil, domainerrors.Unauthorized("SAML_IN_RESPONSE_TO_MISMATCH", "SAML InResponseTo does not match an active AuthnRequest")
	}

	assertion := resp.Assertion
	if assertion.ID == "" || assertion.Subject.NameID == "" {
		return nil, domainerrors.Unauthorized("SAML_MISSING_CLAIMS", "SAML assertion is missing required ID or NameID")
	}

	if assertion.Signature == nil {
		return nil, domainerrors.Unauthorized("SAML_SIGNATURE_MISSING", "Unsigned SAML assertions are rejected")
	}

	// Bind signature ReferenceURI strictly to this exact Assertion ID
	if assertion.Signature.ReferenceURI != "#"+assertion.ID {
		return nil, domainerrors.Unauthorized("SAML_XSW_DETECTED", "SAML signature ReferenceURI does not match verified Assertion ID")
	}

	if cfg.IdPCertificate == nil {
		return nil, domainerrors.Unauthorized("SAML_IDP_CERT_MISSING", "No pinned IdP X.509 certificate configured")
	}

	// STEP 4: Cryptographic digest & signature verification over canonical assertion
	canonical, err := CanonicalAssertionPayload(assertion)
	if err != nil {
		return nil, domainerrors.Unauthorized("SAML_CANONICALIZATION_FAILED", "Failed to canonicalize SAML assertion")
	}
	computedDigest := sha256.Sum256(canonical)
	providedDigest, err := base64.StdEncoding.DecodeString(strings.TrimSpace(assertion.Signature.DigestValue))
	if err != nil || !bytes.Equal(computedDigest[:], providedDigest) {
		return nil, domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "SAML assertion digest mismatch (possible tampering)")
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(assertion.Signature.SignatureValue))
	if err != nil {
		return nil, domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "Malformed SAML signature encoding")
	}

	if err := verifyAssertionSignature(cfg.IdPCertificate.PublicKey, assertion.Signature.Algorithm, computedDigest[:], sigBytes); err != nil {
		return nil, err
	}

	// STEP 5: Validate Issuer, Audience, and Time Window (+/- 30s skew)
	if assertion.Issuer != cfg.ExpectedIssuer || (resp.Issuer != "" && resp.Issuer != cfg.ExpectedIssuer) {
		return nil, domainerrors.Unauthorized("SAML_ISSUER_MISMATCH", "SAML assertion issuer does not match configured IdP")
	}

	audMatched := false
	for _, aud := range assertion.Conditions.AudienceRestriction.Audiences {
		if aud == cfg.ExpectedAudience {
			audMatched = true
			break
		}
	}
	if !audMatched {
		return nil, domainerrors.Unauthorized("SAML_AUDIENCE_MISMATCH", "SAML assertion audience does not include this broker SP")
	}

	notBefore, err := time.Parse(time.RFC3339, assertion.Conditions.NotBefore)
	if err != nil {
		return nil, domainerrors.Unauthorized("SAML_INVALID_CONDITIONS", "Invalid SAML NotBefore timestamp")
	}
	notOnOrAfter, err := time.Parse(time.RFC3339, assertion.Conditions.NotOnOrAfter)
	if err != nil {
		return nil, domainerrors.Unauthorized("SAML_INVALID_CONDITIONS", "Invalid SAML NotOnOrAfter timestamp")
	}

	now := cfg.Now.UTC()
	if now.Add(SAMLClockSkew).Before(notBefore) {
		return nil, domainerrors.Unauthorized("SAML_NOT_YET_VALID", "SAML assertion NotBefore condition not yet satisfied")
	}
	if !now.Add(-SAMLClockSkew).Before(notOnOrAfter) {
		return nil, domainerrors.Unauthorized("SAML_ASSERTION_EXPIRED", "SAML assertion has expired")
	}

	// STEP 6: Extract scopes exclusively from the verified Assertion
	var scopes []string
	if assertion.AttributeStatement != nil {
		for _, attr := range assertion.AttributeStatement.Attributes {
			name := strings.ToLower(strings.TrimSpace(attr.Name))
			if name == "scopes" || name == "scope" || name == "agent_scopes" {
				for _, val := range attr.Values {
					scopes = append(scopes, strings.Fields(val)...)
				}
			}
		}
	}

	return &VerifiedSAMLAssertion{
		AssertionID:  assertion.ID,
		Issuer:       assertion.Issuer,
		SubjectSub:   strings.TrimSpace(assertion.Subject.NameID),
		SessionIndex: strings.TrimSpace(assertion.AuthnStatement.SessionIndex),
		Scopes:       NormalizeScopes(scopes),
		NotOnOrAfter: notOnOrAfter.UTC(),
	}, nil
}

func validateStrictSAMLStructure(rawXML []byte) *domainerrors.DomainError {
	dec := xml.NewDecoder(bytes.NewReader(rawXML))
	dec.Strict = true

	depth := 0
	rootSeen := false
	assertionCount := 0
	seenIDs := make(map[string]struct{})

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return domainerrors.Unauthorized("SAML_MALFORMED_XML", "XML parser error during SAML structural validation")
		}

		switch t := tok.(type) {
		case xml.Directive:
			return domainerrors.Unauthorized("SAML_XXE_BLOCKED", "XML directives are forbidden in SAML responses")
		case xml.StartElement:
			depth++
			if depth == 1 {
				if rootSeen || t.Name.Local != "Response" {
					return domainerrors.Unauthorized("SAML_XSW_DETECTED", "SAML document must have a single <Response> root element")
				}
				rootSeen = true
			}

			for _, attr := range t.Attr {
				if strings.EqualFold(attr.Name.Local, "id") {
					val := strings.TrimSpace(attr.Value)
					if val == "" {
						return domainerrors.Unauthorized("SAML_XSW_DETECTED", "Empty XML ID attribute detected")
					}
					if _, dup := seenIDs[val]; dup {
						return domainerrors.Unauthorized("SAML_XSW_DETECTED", fmt.Sprintf("Duplicate XML ID attribute '%s' detected (XSW defense)", val))
					}
					seenIDs[val] = struct{}{}
				}
			}

			if t.Name.Local == "Assertion" {
				assertionCount++
				if assertionCount > 1 {
					return domainerrors.Unauthorized("SAML_XSW_DETECTED", "Multiple <Assertion> elements detected in SAML response (XSW defense)")
				}
				if depth != 2 {
					return domainerrors.Unauthorized("SAML_XSW_DETECTED", "<Assertion> must be a direct child of <Response> (XSW defense)")
				}
			}
		case xml.EndElement:
			depth--
		}
	}

	if !rootSeen || assertionCount != 1 {
		return domainerrors.Unauthorized("SAML_XSW_DETECTED", "SAML response must contain exactly one top-level <Assertion>")
	}
	return nil
}

func verifyAssertionSignature(pub crypto.PublicKey, alg string, digest, sig []byte) *domainerrors.DomainError {
	switch key := pub.(type) {
	case ed25519.PublicKey:
		if alg != "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519" {
			return domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "SAML signature algorithm does not match Ed25519 IdP certificate")
		}
		if !ed25519.Verify(key, digest, sig) {
			return domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "SAML Ed25519 signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if alg != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
			return domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "SAML signature algorithm does not match RSA-SHA256 IdP certificate")
		}
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, sig); err != nil {
			return domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "SAML RSA-SHA256 signature verification failed")
		}
		return nil
	default:
		return domainerrors.Unauthorized("SAML_SIGNATURE_INVALID", "Unsupported IdP certificate public key algorithm")
	}
}

// GenerateSPMetadataXML renders SAML 2.0 Service Provider metadata XML for IdP onboarding.
func GenerateSPMetadataXML(entityID, acsURL, sloURL string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
  <SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s"/>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s" index="1" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>`, entityID, sloURL, acsURL)
}

