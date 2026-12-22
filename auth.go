package cloudthinker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	expirySkew           = 60 * time.Second
	defaultOAuthEndpoint = "/api/oauth/token"
	// maxExpiresInSeconds caps expires_in below math.MaxInt64 nanoseconds (~292y)
	// so converting to time.Duration never overflows or wraps negative.
	maxExpiresInSeconds = float64(math.MaxInt64/int64(time.Second)) - 1
)

// Tokens holds a validated OAuth access and refresh token pair.
// String, GoString, and LogValue always redact secret token values.
type Tokens struct {
	Access    string
	Refresh   string
	ExpiresAt time.Time
}

// String returns a redacted representation of Tokens so secrets never leak in logs.
func (t Tokens) String() string {
	return fmt.Sprintf("Tokens{Access:[redacted], Refresh:[redacted], ExpiresAt:%s}", t.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString returns a redacted Go-syntax representation of Tokens.
func (t Tokens) GoString() string {
	return t.String()
}

// LogValue implements slog.LogValuer with redacted token fields.
func (t Tokens) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("access", "[redacted]"),
		slog.String("refresh", "[redacted]"),
		slog.Time("expires_at", t.ExpiresAt),
	)
}

// TokenStore persists and optionally loads OAuth tokens across refreshes.
type TokenStore interface {
	Load(ctx context.Context) (Tokens, error)
	Save(ctx context.Context, tokens Tokens) error
}

// OAuthConfig configures OAuth authentication with single-flight token refresh
// on the API origin. String, GoString, and LogValue redact secret fields.
type OAuthConfig struct {
	Access    string
	Refresh   string
	ClientID  string
	ExpiresAt time.Time
	Endpoint  string
	Store     TokenStore
}

// String returns a redacted representation of OAuthConfig.
func (c OAuthConfig) String() string {
	return fmt.Sprintf(
		"OAuthConfig{Access:[redacted], Refresh:[redacted], ClientID:%q, Endpoint:%q, HasStore:%t}",
		c.ClientID,
		c.Endpoint,
		c.Store != nil,
	)
}

// GoString returns a redacted Go-syntax representation of OAuthConfig.
func (c OAuthConfig) GoString() string {
	return c.String()
}

// LogValue implements slog.LogValuer with redacted token fields.
func (c OAuthConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("access", "[redacted]"),
		slog.String("refresh", "[redacted]"),
		slog.String("client_id", c.ClientID),
		slog.Time("expires_at", c.ExpiresAt),
		slog.String("endpoint", c.Endpoint),
		slog.Bool("has_store", c.Store != nil),
	)
}

var accessTokenPrefixes = [4]string{"ct_sat_", "ct_wit_", "ct_pat_", "ct_oat_"}

// ValidateAccessToken checks that value has a supported CloudThinker access
// token prefix (ct_sat_, ct_wit_, ct_pat_, or ct_oat_) and a valid ASCII suffix.
func ValidateAccessToken(value, label string) (string, error) {
	for _, prefix := range accessTokenPrefixes {
		if suffix, ok := strings.CutPrefix(value, prefix); ok && isTokenSuffixValid(suffix) {
			return value, nil
		}
	}
	return "", &ConfigError{
		Message: fmt.Sprintf("%s is not a CloudThinker token of the expected kind.", label),
	}
}

// ValidateRefreshToken checks that value has the ct_ort_ prefix and a valid
// ASCII suffix.
func ValidateRefreshToken(value, label string) (string, error) {
	if suffix, ok := strings.CutPrefix(value, "ct_ort_"); ok && isTokenSuffixValid(suffix) {
		return value, nil
	}
	return "", &ConfigError{
		Message: fmt.Sprintf("%s is not a CloudThinker token of the expected kind.", label),
	}
}

func isTokenSuffixValid(suffix string) bool {
	if len(suffix) == 0 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		b := suffix[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func resolveSameOriginEndpoint(baseURL *url.URL, rawEndpoint string) (*url.URL, error) {
	raw := strings.TrimSpace(rawEndpoint)
	if raw == "" {
		raw = defaultOAuthEndpoint
	}
	resolved, err := baseURL.Parse(raw)
	if err != nil {
		return nil, &ConfigError{
			Message: fmt.Sprintf("invalid oauth.endpoint: %v", err),
			Err:     err,
		}
	}
	sameOrigin := resolved.Scheme == baseURL.Scheme &&
		strings.EqualFold(resolved.Hostname(), baseURL.Hostname()) &&
		effectivePort(resolved) == effectivePort(baseURL)
	if !sameOrigin {
		return nil, &ConfigError{
			Message: "oauth.endpoint must be on the API origin.",
		}
	}
	if resolved.User != nil {
		return nil, &ConfigError{
			Message: "oauth.endpoint must not carry credentials.",
		}
	}
	return resolved, nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

type tokenProvider interface {
	token(ctx context.Context, httpClient *http.Client) (string, uint64, error)
	refresh(ctx context.Context, httpClient *http.Client, rejectedToken string, observedGen uint64) (string, uint64, bool, error)
}

type staticTokenProvider struct {
	access string
}

func newStaticTokenProvider(token string) (*staticTokenProvider, error) {
	validated, err := ValidateAccessToken(token, "token")
	if err != nil {
		return nil, err
	}
	return &staticTokenProvider{access: validated}, nil
}

func (p *staticTokenProvider) token(_ context.Context, _ *http.Client) (string, uint64, error) {
	return p.access, 0, nil
}

func (p *staticTokenProvider) refresh(_ context.Context, _ *http.Client, _ string, _ uint64) (string, uint64, bool, error) {
	return "", 0, false, nil
}

type refreshCall struct {
	done   chan struct{}
	access string
	gen    uint64
	err    error
}

type oauthTokenResponse struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	ExpiresIn    *float64 `json:"expires_in"`
}

type oauthProvider struct {
	endpoint *url.URL
	clientID string
	store    TokenStore
	now      func() time.Time

	mu         sync.Mutex
	tokens     Tokens
	loaded     bool
	generation uint64
	inFlight   *refreshCall
}

func newOAuthProvider(cfg OAuthConfig, baseURL *url.URL) (*oauthProvider, error) {
	endpoint, err := resolveSameOriginEndpoint(baseURL, cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, &ConfigError{Message: "oauth.client_id must not be empty."}
	}

	var tokens Tokens
	loaded := false
	if cfg.Access != "" || cfg.Refresh != "" || cfg.Store == nil {
		access, err := ValidateAccessToken(cfg.Access, "oauth.access")
		if err != nil {
			return nil, err
		}
		refresh, err := ValidateRefreshToken(cfg.Refresh, "oauth.refresh")
		if err != nil {
			return nil, err
		}
		tokens = Tokens{
			Access:    access,
			Refresh:   refresh,
			ExpiresAt: cfg.ExpiresAt,
		}
		loaded = true
	}

	return &oauthProvider{
		endpoint: endpoint,
		clientID: cfg.ClientID,
		store:    cfg.Store,
		now:      time.Now,
		tokens:   tokens,
		loaded:   loaded,
	}, nil
}

func (p *oauthProvider) needsRefresh(expiresAt time.Time) bool {
	if expiresAt.IsZero() {
		return false
	}
	remaining := expiresAt.Sub(p.now())
	return remaining <= expirySkew
}

func (p *oauthProvider) ensureLoaded(ctx context.Context) error {
	p.mu.Lock()
	if p.loaded {
		p.mu.Unlock()
		return nil
	}
	store := p.store
	p.mu.Unlock()

	if store == nil {
		return &ConfigError{Message: "oauth tokens not configured."}
	}
	loadedTokens, err := store.Load(ctx)
	if err != nil {
		return fmt.Errorf("load oauth tokens from store: %w", err)
	}
	access, err := ValidateAccessToken(loadedTokens.Access, "oauth.access")
	if err != nil {
		return err
	}
	refresh, err := ValidateRefreshToken(loadedTokens.Refresh, "oauth.refresh")
	if err != nil {
		return err
	}

	p.mu.Lock()
	if !p.loaded {
		p.tokens = Tokens{
			Access:    access,
			Refresh:   refresh,
			ExpiresAt: loadedTokens.ExpiresAt,
		}
		p.loaded = true
	}
	p.mu.Unlock()
	return nil
}

func (p *oauthProvider) token(ctx context.Context, httpClient *http.Client) (string, uint64, error) {
	if err := p.ensureLoaded(ctx); err != nil {
		return "", 0, err
	}

	p.mu.Lock()
	if p.inFlight != nil {
		call := p.inFlight
		p.mu.Unlock()
		return waitRefreshCall(ctx, call)
	}
	if !p.needsRefresh(p.tokens.ExpiresAt) {
		access := p.tokens.Access
		gen := p.generation
		p.mu.Unlock()
		return access, gen, nil
	}
	call := &refreshCall{done: make(chan struct{})}
	p.inFlight = call
	refreshToken := p.tokens.Refresh
	p.mu.Unlock()

	return p.runRefresh(ctx, httpClient, refreshToken, call)
}

func (p *oauthProvider) refresh(
	ctx context.Context,
	httpClient *http.Client,
	rejectedToken string,
	observedGen uint64,
) (string, uint64, bool, error) {
	if err := p.ensureLoaded(ctx); err != nil {
		return "", 0, false, err
	}

	p.mu.Lock()
	if p.inFlight != nil {
		call := p.inFlight
		p.mu.Unlock()
		access, gen, err := waitRefreshCall(ctx, call)
		if err != nil {
			return "", 0, false, err
		}
		return access, gen, true, nil
	}
	if p.generation != observedGen || p.tokens.Access != rejectedToken {
		access := p.tokens.Access
		gen := p.generation
		p.mu.Unlock()
		return access, gen, true, nil
	}
	call := &refreshCall{done: make(chan struct{})}
	p.inFlight = call
	refreshToken := p.tokens.Refresh
	p.mu.Unlock()

	access, gen, err := p.runRefresh(ctx, httpClient, refreshToken, call)
	if err != nil {
		return "", 0, false, err
	}
	return access, gen, true, nil
}

func waitRefreshCall(ctx context.Context, call *refreshCall) (string, uint64, error) {
	select {
	case <-call.done:
		return call.access, call.gen, call.err
	case <-ctx.Done():
		return "", 0, &NetworkError{
			Message:        fmt.Sprintf("token refresh cancelled: %v", ctx.Err()),
			TimedOut:       errors.Is(ctx.Err(), context.DeadlineExceeded),
			UnknownOutcome: false,
			Err:            ctx.Err(),
		}
	}
}

func (p *oauthProvider) runRefresh(
	ctx context.Context,
	httpClient *http.Client,
	refreshToken string,
	call *refreshCall,
) (string, uint64, error) {
	nextTokens, exchangeErr := p.exchange(ctx, httpClient, refreshToken)

	var access string
	var gen uint64
	var resultErr error = exchangeErr

	p.mu.Lock()
	if exchangeErr == nil {
		// Always retain the rotated token pair in memory once the server has
		// accepted the refresh, even if persisting to TokenStore later fails,
		// so subsequent calls never replay the consumed refresh token.
		p.tokens = nextTokens
		p.generation++
		access = nextTokens.Access
		gen = p.generation
	}
	p.mu.Unlock()

	if exchangeErr == nil && p.store != nil {
		if saveErr := p.store.Save(ctx, nextTokens); saveErr != nil {
			resultErr = fmt.Errorf("save refreshed oauth tokens: %w", saveErr)
		}
	}

	p.mu.Lock()
	call.access = access
	call.gen = gen
	call.err = resultErr
	p.inFlight = nil
	close(call.done)
	p.mu.Unlock()

	return access, gen, resultErr
}

func (p *oauthProvider) exchange(
	ctx context.Context,
	httpClient *http.Client,
	refreshToken string,
) (Tokens, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", p.clientID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return Tokens{}, &ConfigError{
			Message: fmt.Sprintf("build token refresh request: %v", err),
			Err:     err,
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return Tokens{}, &NetworkError{
			Message:        fmt.Sprintf("Token refresh failed to reach CloudThinker: %v", err),
			TimedOut:       isTimeoutError(err),
			UnknownOutcome: false,
			Err:            err,
		}
	}
	body, readErr := readAndCloseBody(resp.Body)
	if readErr != nil {
		return Tokens{}, &NetworkError{
			Message:        fmt.Sprintf("Failed to read token refresh response: %v", readErr),
			TimedOut:       isTimeoutError(readErr),
			UnknownOutcome: false,
			Err:            readErr,
		}
	}

	status := resp.StatusCode
	requestID := resp.Header.Get("X-Request-ID")
	if status < 200 || status >= 300 {
		return Tokens{}, refreshFailedError(status, requestID, resp.Header)
	}

	var payload oauthTokenResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return Tokens{}, refreshFailedError(status, requestID, resp.Header)
	}

	access, err := ValidateAccessToken(payload.AccessToken, "access_token")
	if err != nil {
		return Tokens{}, err
	}
	refresh, err := ValidateRefreshToken(payload.RefreshToken, "refresh_token")
	if err != nil {
		return Tokens{}, err
	}

	var expiresAt time.Time
	if payload.ExpiresIn != nil {
		secs := *payload.ExpiresIn
		if math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 || secs >= maxExpiresInSeconds {
			return Tokens{}, refreshFailedError(status, requestID, resp.Header)
		}
		ttl := time.Duration(secs * float64(time.Second))
		if ttl < 0 {
			return Tokens{}, refreshFailedError(status, requestID, resp.Header)
		}
		expiresAt = p.now().Add(ttl)
	}

	return Tokens{
		Access:    access,
		Refresh:   refresh,
		ExpiresAt: expiresAt,
	}, nil
}

func readAndCloseBody(body io.ReadCloser) ([]byte, error) {
	data, readErr := io.ReadAll(body)
	closeErr := body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}
