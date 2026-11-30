package security

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	domainerrors "github.com/enterprise/agent-delegation-broker/internal/shared/errors"
)

// DNSResolver abstracts DNS lookups for deterministic unit testing against DNS rebinding.
type DNSResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// SSRFPolicyOptions configures outbound URL allowlisting for OIDC discovery, JWKS, and webhooks (OWASP A10).
type SSRFPolicyOptions struct {
	AllowedHosts      []string
	AllowLocalDevHTTP bool
	Resolver          DNSResolver
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network"
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 Private
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 Loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-Local & Cloud Metadata (169.254.169.254)
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 Private
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 Private
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("::/128"),          // IPv6 Unspecified
	netip.MustParsePrefix("::1/128"),         // IPv6 Loopback
	netip.MustParsePrefix("fc00::/7"),        // IPv6 Unique Local (includes AWS IMDSv2 fd00:ec2::254)
	netip.MustParsePrefix("fe80::/10"),       // IPv6 Link-Local
	netip.MustParsePrefix("ff00::/8"),        // IPv6 Multicast
}

// IsBlockedAddr returns true for any private, loopback, link-local, metadata, or invalid IP address.
// Uses Addr.Unmap() so IPv4-mapped IPv6 addresses like ::ffff:169.254.169.254 cannot bypass IPv4 rules.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	normalized := addr.Unmap()
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(normalized) {
			return true
		}
	}
	return false
}

// ValidateOutboundURL enforces HTTPS, optional host allowlisting, and DNS-resolved IP filtering.
func ValidateOutboundURL(ctx context.Context, rawURL string, opts SSRFPolicyOptions) (*url.URL, *domainerrors.DomainError) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, ssrfError("Malformed outbound URL")
	}

	if parsed.User != nil {
		return nil, ssrfError("Credentials embedded in URL are forbidden")
	}

	hostname := strings.ToLower(parsed.Hostname())
	isHTTPS := parsed.Scheme == "https"
	isDevLocalAllowed := opts.AllowLocalDevHTTP &&
		parsed.Scheme == "http" &&
		(hostname == "localhost" || hostname == "127.0.0.1")

	if !isHTTPS && !isDevLocalAllowed {
		return nil, ssrfError(fmt.Sprintf("Protocol '%s' is not permitted; HTTPS is required", parsed.Scheme))
	}

	if len(opts.AllowedHosts) > 0 {
		allowed := false
		for _, h := range opts.AllowedHosts {
			if strings.ToLower(strings.TrimSpace(h)) == hostname {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, ssrfError(fmt.Sprintf("Host '%s' is not in the outbound domain allowlist", hostname))
		}
	}

	if isDevLocalAllowed {
		return parsed, nil
	}

	// Literal IP check
	if literalAddr, parseErr := netip.ParseAddr(hostname); parseErr == nil {
		if IsBlockedAddr(literalAddr) {
			return nil, ssrfError(fmt.Sprintf("Direct access to private or reserved IP '%s' is blocked", hostname))
		}
		return parsed, nil
	}

	if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.HasSuffix(hostname, ".internal") {
		return nil, ssrfError(fmt.Sprintf("Internal hostname '%s' is blocked", hostname))
	}

	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	addrs, lookupErr := resolver.LookupNetIP(ctx, "ip", hostname)
	if lookupErr != nil || len(addrs) == 0 {
		return nil, ssrfError(fmt.Sprintf("DNS resolution failed for host '%s'", hostname))
	}

	for _, addr := range addrs {
		if IsBlockedAddr(addr) {
			return nil, ssrfError(fmt.Sprintf("Host '%s' resolved to blocked IP '%s'", hostname, addr.String()))
		}
	}

	return parsed, nil
}

func ssrfError(detail string) *domainerrors.DomainError {
	return domainerrors.New("SSRF_TARGET_BLOCKED", "Outbound URL Blocked by SSRF Policy", http.StatusUnprocessableEntity, detail, nil)
}

