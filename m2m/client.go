package m2m

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config configures the Machine-to-Machine client.
type Config struct {
	// TokenURL is the token endpoint (e.g. "https://auth.vkosh.com/oauth2/v1/token").
	TokenURL string

	// ClientID is the confidential client's ID.
	ClientID string

	// ClientSecret is the confidential client's secret.
	ClientSecret string

	// Scopes requested for the M2M token (optional).
	Scopes []string

	// HTTPClient is used to request tokens. Defaults to 10s timeout client.
	HTTPClient *http.Client
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type tokenCall struct {
	done  chan struct{}
	token string
	err   error
}

// Client manages automated M2M access tokens with thread-safe caching,
// singleflight coalescing on cold/expired fetches, and pre-expiry refresh.
type Client struct {
	cfg Config

	mu          sync.RWMutex
	accessToken string
	expiresAt   time.Time
	inFlight    *tokenCall
}

// NewClient creates a new M2M token manager.
func NewClient(cfg Config) (*Client, error) {
	if cfg.TokenURL == "" {
		return nil, errors.New("m2m: TokenURL must be specified")
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("m2m: ClientID and ClientSecret must be specified")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}

	return &Client{cfg: cfg}, nil
}

// Token returns a valid access token, refreshing it automatically before expiry.
// Concurrent callers hitting an empty or expired cache coalesce onto a single
// upstream token request (singleflight). Does not hold the mutex across network
// I/O and sends Basic auth only (RFC 6749 §2.3.1, #403).
func (c *Client) Token(ctx context.Context) (string, error) {
	if c == nil {
		return "", errors.New("m2m: client is nil")
	}

	// Fast path: cached token is still valid.
	c.mu.RLock()
	if c.accessToken != "" && time.Now().Before(c.expiresAt) {
		token := c.accessToken
		c.mu.RUnlock()
		return token, nil
	}
	c.mu.RUnlock()

	// Slow path: acquire write lock to either join an in-flight refresh or start one.
	c.mu.Lock()
	if c.accessToken != "" && time.Now().Before(c.expiresAt) {
		token := c.accessToken
		c.mu.Unlock()
		return token, nil
	}
	if call := c.inFlight; call != nil {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.token, call.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	call := &tokenCall{done: make(chan struct{})}
	c.inFlight = call
	c.mu.Unlock()

	// Detach cancellation from the initiating caller so one timed-out waiter
	// does not abort a shared token fetch for other concurrent callers.
	// The request remains bounded by c.cfg.HTTPClient.Timeout.
	token, expiresAt, err := c.fetchToken(context.WithoutCancel(ctx))

	c.mu.Lock()
	if err == nil {
		c.accessToken = token
		c.expiresAt = expiresAt
	}
	call.token = token
	call.err = err
	c.inFlight = nil
	close(call.done)
	c.mu.Unlock()

	return token, err
}

func (c *Client) fetchToken(ctx context.Context) (string, time.Time, error) {
	form := url.Values{
		"grant_type": {"client_credentials"},
	}
	if len(c.cfg.Scopes) > 0 {
		form.Set("scope", strings.Join(c.cfg.Scopes, " "))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)

	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: token request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", time.Time{}, fmt.Errorf("m2m: token request returned status %d: %s", resp.StatusCode, string(body))
	}

	var tr tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: failed to decode token response: %w", err)
	}
	if tr.AccessToken == "" || tr.ExpiresIn <= 0 {
		return "", time.Time{}, errors.New("m2m: token response missing access_token or valid expires_in")
	}

	ttl := time.Duration(tr.ExpiresIn) * time.Second
	// Refresh 60s early for normal tokens; for short-lived tokens (<=60s), refresh at 80% TTL.
	margin := 60 * time.Second
	if ttl <= margin {
		margin = ttl / 5
	}
	return tr.AccessToken, time.Now().Add(ttl - margin), nil
}
