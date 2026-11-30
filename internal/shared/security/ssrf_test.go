package security_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/enterprise/agent-delegation-broker/internal/shared/security"
)

type stubDNSResolver struct {
	addrs []netip.Addr
	err   error
}

func (s stubDNSResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return s.addrs, s.err
}

func TestValidateOutboundURL_AllowsPublicHTTPSAndBlocksSSRF(t *testing.T) {
	// 1. ARRANGE
	publicResolver := stubDNSResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}
	rebindingResolver := stubDNSResolver{addrs: []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("169.254.169.254"),
	}}

	// 2. ACT & 3. ASSERT: Allowed public HTTPS
	u, domainErr := security.ValidateOutboundURL(context.Background(), "https://idp.enterprise.example/.well-known/openid-configuration", security.SSRFPolicyOptions{
		AllowedHosts: []string{"idp.enterprise.example"},
		Resolver:     publicResolver,
	})
	if domainErr != nil || u == nil || u.Hostname() != "idp.enterprise.example" {
		t.Fatalf("expected valid public HTTPS URL, got url=%v err=%v", u, domainErr)
	}

	// Dangerous SSRF targets (cloud metadata, RFC 1918, loopback, IPv4-mapped IPv6 bypass)
	dangerous := []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/.well-known/jwks.json",
		"https://10.0.0.1/jwks.json",
		"https://172.16.0.1/jwks.json",
		"https://192.168.1.1/jwks.json",
		"https://[::1]/jwks.json",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://[fd00:ec2::254]/latest/meta-data/",
		"https://localhost/jwks.json",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://user:pass@idp.enterprise.example/jwks.json",
	}
	for _, target := range dangerous {
		if _, err := security.ValidateOutboundURL(context.Background(), target, security.SSRFPolicyOptions{Resolver: publicResolver}); err == nil {
			t.Fatalf("expected SSRF target to be blocked: %s", target)
		}
	}

	// DNS rebinding attack
	if _, err := security.ValidateOutboundURL(context.Background(), "https://evil-idp.example/jwks.json", security.SSRFPolicyOptions{Resolver: rebindingResolver}); err == nil {
		t.Fatalf("expected DNS rebinding host resolving to 169.254.169.254 to be blocked")
	}

	// Explicit local dev allowlist for Mock IdP
	if _, err := security.ValidateOutboundURL(context.Background(), "http://localhost:4001/.well-known/openid-configuration", security.SSRFPolicyOptions{}); err == nil {
		t.Fatalf("expected http://localhost to be blocked by default")
	}
	if _, err := security.ValidateOutboundURL(context.Background(), "http://localhost:4001/.well-known/openid-configuration", security.SSRFPolicyOptions{AllowLocalDevHTTP: true}); err != nil {
		t.Fatalf("expected http://localhost to be permitted when AllowLocalDevHTTP=true, got %v", err)
	}
}

