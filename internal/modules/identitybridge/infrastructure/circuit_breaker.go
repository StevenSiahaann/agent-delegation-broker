package infrastructure

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/enterprise/agent-delegation-broker/internal/modules/identitybridge/application"
	"github.com/enterprise/agent-delegation-broker/internal/shared/security"
)

// CircuitBreaker implements Rule 10 resilience (CLOSED -> OPEN -> HALF_OPEN) for upstream IdP calls.
type CircuitState string

const (
	CircuitClosed   CircuitState = "CLOSED"
	CircuitOpen     CircuitState = "OPEN"
	CircuitHalfOpen CircuitState = "HALF_OPEN"
)

var ErrCircuitOpen = errors.New("upstream idp circuit breaker is open")

type CircuitBreaker struct {
	mu               sync.Mutex
	state            CircuitState
	consecutiveFails int
	failureThreshold int
	resetTimeout     time.Duration
	openedAt         time.Time
	nowFn            func() time.Time
}

func NewCircuitBreaker(failureThreshold int, resetTimeout time.Duration, nowFn func() time.Time) *CircuitBreaker {
	if failureThreshold <= 0 {
		failureThreshold = 5
	}
	if resetTimeout <= 0 {
		resetTimeout = 30 * time.Second
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &CircuitBreaker{
		state:            CircuitClosed,
		failureThreshold: failureThreshold,
		resetTimeout:     resetTimeout,
		nowFn:            nowFn,
	}
}

func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}

func (cb *CircuitBreaker) Execute(fn func() error) error {
	cb.mu.Lock()
	if cb.state == CircuitOpen {
		if cb.nowFn().Sub(cb.openedAt) >= cb.resetTimeout {
			cb.state = CircuitHalfOpen
		} else {
			cb.mu.Unlock()
			return ErrCircuitOpen
		}
	}
	cb.mu.Unlock()

	err := fn()

	cb.mu.Lock()
	defer cb.mu.Unlock()
	if err != nil {
		cb.consecutiveFails++
		if cb.consecutiveFails >= cb.failureThreshold || cb.state == CircuitHalfOpen {
			cb.state = CircuitOpen
			cb.openedAt = cb.nowFn()
		}
		return err
	}

	cb.consecutiveFails = 0
	cb.state = CircuitClosed
	return nil
}

// ComputeJitteredTTL applies Rule 13 anti-stampede jitter (+10% to +20% of base TTL).
func ComputeJitteredTTL(baseTTL time.Duration) time.Duration {
	if baseTTL <= 0 {
		return 0
	}
	minJitter := float64(baseTTL) * 0.10
	maxJitter := float64(baseTTL) * 0.20
	jitter := minJitter + rand.Float64()*(maxJitter-minJitter)
	return baseTTL + time.Duration(jitter)
}

type cachedJWKS struct {
	keys      map[string]ed25519.PublicKey
	expiresAt time.Time
}

// HTTPOidcIdPClient calls upstream OIDC IdPs behind SSRF Guard, Circuit Breaker, and Jittered JWKS Cache.
type HTTPOidcIdPClient struct {
	httpClient   *http.Client
	breaker      *CircuitBreaker
	ssrfOpts     security.SSRFPolicyOptions
	jwksBaseTTL  time.Duration
	nowFn        func() time.Time

	mu        sync.RWMutex
	jwksCache map[string]cachedJWKS
}

func NewHTTPOidcIdPClient(
	httpClient *http.Client,
	breaker *CircuitBreaker,
	ssrfOpts security.SSRFPolicyOptions,
	jwksBaseTTL time.Duration,
	nowFn func() time.Time,
) *HTTPOidcIdPClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	if breaker == nil {
		breaker = NewCircuitBreaker(5, 30*time.Second, nowFn)
	}
	if jwksBaseTTL <= 0 {
		jwksBaseTTL = 5 * time.Minute
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &HTTPOidcIdPClient{
		httpClient:  httpClient,
		breaker:     breaker,
		ssrfOpts:    ssrfOpts,
		jwksBaseTTL: jwksBaseTTL,
		nowFn:       nowFn,
		jwksCache:   make(map[string]cachedJWKS),
	}
}

func (c *HTTPOidcIdPClient) FetchDiscovery(ctx context.Context, issuerURL string) (*application.OidcDiscoveryDocument, error) {
	discoveryURL := strings.TrimRight(issuerURL, "/") + "/.well-known/openid-configuration"
	if _, ssrfErr := security.ValidateOutboundURL(ctx, discoveryURL, c.ssrfOpts); ssrfErr != nil {
		return nil, ssrfErr
	}

	var doc application.OidcDiscoveryDocument
	err := c.breaker.Execute(func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
		if err != nil {
			return err
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oidc discovery status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil {
			return err
		}
		return json.Unmarshal(body, &doc)
	})
	if err != nil {
		return nil, err
	}
	return &doc, nil
}

func (c *HTTPOidcIdPClient) ExchangeAuthorizationCode(
	ctx context.Context,
	tokenEndpoint, clientID, clientSecret, code, redirectURI, codeVerifier string,
) (*application.OidcTokenExchangeResult, error) {
	if _, ssrfErr := security.ValidateOutboundURL(ctx, tokenEndpoint, c.ssrfOpts); ssrfErr != nil {
		return nil, ssrfErr
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)

	var out application.OidcTokenExchangeResult
	err := c.breaker.Execute(func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oidc token endpoint status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		if err != nil {
			return err
		}
		return json.Unmarshal(body, &out)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPOidcIdPClient) FetchEd25519JWKS(ctx context.Context, jwksURI string) (map[string]ed25519.PublicKey, error) {
	now := c.nowFn()
	c.mu.RLock()
	if entry, ok := c.jwksCache[jwksURI]; ok && now.Before(entry.expiresAt) {
		c.mu.RUnlock()
		return entry.keys, nil
	}
	c.mu.RUnlock()

	if _, ssrfErr := security.ValidateOutboundURL(ctx, jwksURI, c.ssrfOpts); ssrfErr != nil {
		return nil, ssrfErr
	}

	var rawJWKS struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
		} `json:"keys"`
	}

	err := c.breaker.Execute(func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
		if err != nil {
			return err
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oidc jwks status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		if err != nil {
			return err
		}
		return json.Unmarshal(body, &rawJWKS)
	})
	if err != nil {
		return nil, err
	}

	keys := make(map[string]ed25519.PublicKey, len(rawJWKS.Keys))
	for _, k := range rawJWKS.Keys {
		if k.Kty == "OKP" && k.Crv == "Ed25519" && k.Kid != "" {
			pubBytes, decErr := base64.RawURLEncoding.DecodeString(k.X)
			if decErr == nil && len(pubBytes) == ed25519.PublicKeySize {
				keys[k.Kid] = ed25519.PublicKey(pubBytes)
			}
		}
	}

	c.mu.Lock()
	c.jwksCache[jwksURI] = cachedJWKS{
		keys:      keys,
		expiresAt: now.Add(ComputeJitteredTTL(c.jwksBaseTTL)),
	}
	c.mu.Unlock()

	return keys, nil
}

