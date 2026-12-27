package cloudthinker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cloudthinker "github.com/cloudthinker-ai/cloudthinker-go"
)

type testItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type testPayload struct {
	Value string `json:"value"`
}

type recordingTokenStore struct {
	mu      sync.Mutex
	tokens  cloudthinker.Tokens
	loadErr error
	saveErr error
	loads   atomic.Int64
	saves   atomic.Int64
}

func (s *recordingTokenStore) Load(_ context.Context) (cloudthinker.Tokens, error) {
	s.loads.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens, s.loadErr
}

func (s *recordingTokenStore) Save(_ context.Context, tokens cloudthinker.Tokens) error {
	s.saves.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = tokens
	return s.saveErr
}

func TestURLValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		rawURL  string
		wantErr bool
	}{
		{name: "https production", rawURL: "https://app.cloudthinker.io/api/public", wantErr: false},
		{name: "http localhost", rawURL: "http://localhost:8000/api/public", wantErr: false},
		{name: "http subdomain localhost", rawURL: "http://dev.localhost:8000/api/public", wantErr: false},
		{name: "http ipv4 loopback", rawURL: "http://127.0.0.1:8080/api/public", wantErr: false},
		{name: "http ipv6 loopback", rawURL: "http://[::1]:8080/api/public", wantErr: false},
		{name: "http non-local rejected", rawURL: "http://app.cloudthinker.io/api/public", wantErr: true},
		{name: "http example rejected", rawURL: "http://example.com/api/public", wantErr: true},
		{name: "userinfo user:pass rejected", rawURL: "https://user:pass@app.cloudthinker.io/api/public", wantErr: true},
		{name: "userinfo user rejected", rawURL: "https://user@app.cloudthinker.io/api/public", wantErr: true},
		{name: "query rejected", rawURL: "https://app.cloudthinker.io/api/public?foo=bar", wantErr: true},
		{name: "fragment rejected", rawURL: "https://app.cloudthinker.io/api/public#frag", wantErr: true},
		{name: "ftp scheme rejected", rawURL: "ftp://app.cloudthinker.io/api/public", wantErr: true},
		{name: "missing host rejected", rawURL: "https:///api/public", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, err := cloudthinker.New(
				cloudthinker.WithBaseURL(tc.rawURL),
				cloudthinker.WithToken("ct_sat_valid_123"),
			)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for URL %q, got nil", tc.rawURL)
				}
				var cfgErr *cloudthinker.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Fatalf("expected *ConfigError, got %T: %v", err, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected URL %q to succeed, got error: %v", tc.rawURL, err)
			}
			if closeErr := client.Close(); closeErr != nil {
				t.Fatalf("Close returned error: %v", closeErr)
			}
		})
	}
}

func TestAuthValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts []cloudthinker.Option
	}{
		{
			name: "missing auth",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
			},
		},
		{
			name: "invalid token prefix",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithToken("invalid_prefix_123"),
			},
		},
		{
			name: "refresh token passed as access token",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithToken("ct_ort_refresh_not_access"),
			},
		},
		{
			name: "cross-origin oauth endpoint",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
					Access:   "ct_oat_abc",
					Refresh:  "ct_ort_xyz",
					ClientID: "client-1",
					Endpoint: "https://evil.example.com/token",
				}),
			},
		},
		{
			name: "oauth endpoint with credentials",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
					Access:   "ct_oat_abc",
					Refresh:  "ct_ort_xyz",
					ClientID: "client-1",
					Endpoint: "https://user:pass@app.cloudthinker.io/api/oauth/token",
				}),
			},
		},
		{
			name: "both token and oauth",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithToken("ct_sat_abc"),
				cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
					Access:   "ct_oat_abc",
					Refresh:  "ct_ort_xyz",
					ClientID: "client-1",
				}),
			},
		},
		{
			name: "empty oauth client id",
			opts: []cloudthinker.Option{
				cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
				cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
					Access:   "ct_oat_abc",
					Refresh:  "ct_ort_xyz",
					ClientID: "   ",
				}),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := cloudthinker.New(tc.opts...); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}

func TestSingleFlightOAuthRefreshRunsOnceUnderConcurrency(t *testing.T) {
	t.Parallel()

	var refreshCalls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/oauth/token":
			refreshCalls.Add(1)
			time.Sleep(40 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"ct_oat_fresh_token","refresh_token":"ct_ort_fresh_refresh","expires_in":3600}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/public/v1/token":
			if r.Header.Get("Authorization") == "Bearer ct_oat_old_token" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthenticated","category":"unauthenticated","message":"expired","retryable":false}}`))
				return
			}
			if r.Header.Get("Authorization") == "Bearer ct_oat_fresh_token" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"value":"ok"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	store := &recordingTokenStore{}
	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
			Access:    "ct_oat_old_token",
			Refresh:   "ct_ort_old_refresh",
			ClientID:  "cli-test",
			ExpiresAt: time.Now().Add(time.Hour),
			Store:     store,
		}),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw, callErr := client.Token().Get(context.Background())
			if callErr != nil {
				errs <- callErr
				return
			}
			decoded, decodeErr := cloudthinker.DecodeResponse[testPayload](raw)
			if decodeErr != nil {
				errs <- decodeErr
				return
			}
			if decoded.Data.Value != "ok" {
				errs <- fmt.Errorf("unexpected value %q", decoded.Data.Value)
			}
		}()
	}
	wg.Wait()
	close(errs)

	for callErr := range errs {
		t.Fatalf("concurrent request failed: %v", callErr)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 single-flight refresh call, got %d", got)
	}
	if got := store.saves.Load(); got != 1 {
		t.Fatalf("expected 1 token store save, got %d", got)
	}
}

func TestOAuthTokenStoreLazyLoadAndWaiterContextCancel(t *testing.T) {
	t.Parallel()

	refreshStarted := make(chan struct{})
	releaseRefresh := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oauth/token":
			close(refreshStarted)
			<-releaseRefresh
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"ct_oat_loaded_fresh","refresh_token":"ct_ort_loaded_fresh","expires_in":3600}`))
		case "/api/public/v1/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"loaded-ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	store := &recordingTokenStore{
		tokens: cloudthinker.Tokens{
			Access:    "ct_oat_expired_token",
			Refresh:   "ct_ort_expired_refresh",
			ExpiresAt: time.Now().Add(-time.Minute),
		},
	}
	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
			ClientID: "cli-test",
			Store:    store,
		}),
	)
	if err != nil {
		t.Fatalf("New with lazy store failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	leaderDone := make(chan error, 1)
	go func() {
		raw, callErr := client.Token().Get(context.Background())
		if callErr != nil {
			leaderDone <- callErr
			return
		}
		resp, decErr := cloudthinker.DecodeResponse[testPayload](raw)
		if decErr != nil {
			leaderDone <- decErr
			return
		}
		if resp.Data.Value != "loaded-ok" {
			leaderDone <- fmt.Errorf("unexpected value: %q", resp.Data.Value)
			return
		}
		leaderDone <- nil
	}()

	<-refreshStarted

	// Second caller waits on the single-flight broadcast channel, then cancels its own context.
	waiterCtx, cancelWaiter := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelWaiter()
	_, waiterErr := client.Token().Get(waiterCtx)
	if waiterErr == nil {
		t.Fatal("expected waiter context cancellation error, got nil")
	}
	var netErr *cloudthinker.NetworkError
	if !errors.As(waiterErr, &netErr) || !netErr.TimedOut {
		t.Fatalf("expected timed-out *NetworkError for waiter, got %T: %v", waiterErr, waiterErr)
	}

	close(releaseRefresh)
	if leaderErr := <-leaderDone; leaderErr != nil {
		t.Fatalf("leader request failed: %v", leaderErr)
	}
	if store.loads.Load() != 1 {
		t.Fatalf("expected 1 store load, got %d", store.loads.Load())
	}
	if store.saves.Load() != 1 {
		t.Fatalf("expected 1 store save, got %d", store.saves.Load())
	}
}

func TestOAuthRefreshRejectsInvalidExpiresIn(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
	}{
		{
			name: "overflowing expires_in",
			body: `{"access_token":"ct_oat_fresh","refresh_token":"ct_ort_fresh","expires_in":1e20}`,
		},
		{
			name: "negative expires_in",
			body: `{"access_token":"ct_oat_fresh","refresh_token":"ct_ort_fresh","expires_in":-5}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/oauth/token" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer server.Close()

			client, err := cloudthinker.New(
				cloudthinker.WithBaseURL(server.URL+"/api/public"),
				cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
					Access:    "ct_oat_old",
					Refresh:   "ct_ort_old",
					ClientID:  "cli-test",
					ExpiresAt: time.Now(),
				}),
			)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			_, err = client.Token().Get(context.Background())
			apiErr, ok := cloudthinker.AsAPIError(err)
			if !ok {
				t.Fatalf("expected *APIError, got %T: %v", err, err)
			}
			if apiErr.Code != "refresh_failed" {
				t.Fatalf("expected code refresh_failed, got %q", apiErr.Code)
			}
		})
	}
}

func TestRefusesCredentialsOutsideBaseURLAndRedirects(t *testing.T) {
	t.Parallel()

	var evilHits atomic.Int64
	evilServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilServer.Close()

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/public/v1/redirect" {
			http.Redirect(w, r, evilServer.URL+"/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer apiServer.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(apiServer.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_secret_token"),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	t.Run("missing leading slash rejected", func(t *testing.T) {
		_, reqErr := client.RawRequest(context.Background(), http.MethodGet, "v1/token", nil, nil, nil, nil)
		var cfgErr *cloudthinker.ConfigError
		if !errors.As(reqErr, &cfgErr) {
			t.Fatalf("expected *ConfigError, got %T: %v", reqErr, reqErr)
		}
	})

	t.Run("path traversal segment rejected", func(t *testing.T) {
		_, wsErr := client.Workspace("../admin")
		var cfgErr *cloudthinker.ConfigError
		if !errors.As(wsErr, &cfgErr) {
			t.Fatalf("expected *ConfigError, got %T: %v", wsErr, wsErr)
		}
	})

	t.Run("302 redirect refused and never leaks auth", func(t *testing.T) {
		_, reqErr := client.RawRequest(context.Background(), http.MethodGet, "/v1/redirect", nil, nil, nil, nil)
		apiErr, ok := cloudthinker.AsAPIError(reqErr)
		if !ok {
			t.Fatalf("expected *APIError on redirect refusal, got %T: %v", reqErr, reqErr)
		}
		if apiErr.StatusCode != http.StatusFound {
			t.Fatalf("expected status 302, got %d", apiErr.StatusCode)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("expected 0 hits on redirect target, got %d", evilHits.Load())
		}
	})
}

func TestIdempotencyKeyStableAcross429RetriesAndParsesMeta(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var seenKeys []string
	var attempts atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/public/v1/workspaces/ws-1/items" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("If-Match") != `"etag-v1"` {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		mu.Lock()
		seenKeys = append(seenKeys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()

		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","category":"rate_limited","message":"slow down","retryable":true}}`))
			return
		}
		w.Header().Set("X-Request-ID", "req-abc")
		w.Header().Set("ETag", `"etag-v2"`)
		w.Header().Set("Deprecation", "true")
		w.Header().Set("Sunset", "Wed, 01 Jan 2030 00:00:00 GMT")
		w.Header().Set("RateLimit-Limit", "100")
		w.Header().Set("RateLimit-Remaining", "98")
		w.Header().Set("RateLimit-Reset", "30")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"value":"created"}`))
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(2),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := cloudthinker.Fetch[testPayload](
		context.Background(),
		client,
		http.MethodPost,
		"/v1/workspaces/{workspace_id}/items",
		nil,
		nil,
		cloudthinker.BodyOf(testPayload{Value: "hello"}),
		&cloudthinker.WriteOptions{ETag: `"etag-v1"`},
	)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if resp.Data.Value != "created" {
		t.Fatalf("unexpected data: %+v", resp.Data)
	}
	if resp.Meta.StatusCode != http.StatusCreated ||
		resp.Meta.RequestID != "req-abc" ||
		resp.Meta.ETag != `"etag-v2"` ||
		resp.Meta.Deprecation != "true" ||
		resp.Meta.RateLimitLimit == nil || *resp.Meta.RateLimitLimit != 100 ||
		resp.Meta.RateLimitRemaining == nil || *resp.Meta.RateLimitRemaining != 98 ||
		resp.Meta.RateLimitReset == nil || *resp.Meta.RateLimitReset != 30 {
		t.Fatalf("unexpected meta: %+v", resp.Meta)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenKeys) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(seenKeys))
	}
	if seenKeys[0] == "" || seenKeys[0] != seenKeys[1] {
		t.Fatalf("expected stable non-empty idempotency key across retries, got %v", seenKeys)
	}
}

func TestNoAutoRetryOnUnknownOutcome(t *testing.T) {
	t.Parallel()

	var unknownHits atomic.Int64
	var timeoutHits atomic.Int64
	var rateLimitHits atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/v1/workspaces/ws-1/dispatch":
			unknownHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"dependency_unavailable","category":"dependency_unavailable","message":"outcome unknown","outcome":"unknown","retryable":true}}`))
		case "/api/public/v1/workspaces/ws-1/dispatch-timeout":
			timeoutHits.Add(1)
			time.Sleep(300 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"late"}`))
		case "/api/public/v1/workspaces/ws-1/dispatch-429":
			n := rateLimitHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","category":"rate_limited","message":"too many","retryable":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"value":"ok-after-429"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(3),
		cloudthinker.WithTimeout(100*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	opts := cloudthinker.NoAutoRetryOnUnknownOutcome()

	t.Run("503 unknown outcome does not retry", func(t *testing.T) {
		_, reqErr := client.RawRequest(
			context.Background(),
			http.MethodPost,
			"/v1/workspaces/{workspace_id}/dispatch",
			nil,
			nil,
			cloudthinker.BodyOf(testPayload{Value: "run"}),
			opts,
		)
		apiErr, ok := cloudthinker.AsAPIError(reqErr)
		if !ok || !apiErr.HasUnknownOutcome() {
			t.Fatalf("expected APIError with unknown outcome, got %T: %v", reqErr, reqErr)
		}
		if unknownHits.Load() != 1 {
			t.Fatalf("expected 1 hit, got %d", unknownHits.Load())
		}
	})

	t.Run("timeout does not retry", func(t *testing.T) {
		_, reqErr := client.RawRequest(
			context.Background(),
			http.MethodPost,
			"/v1/workspaces/{workspace_id}/dispatch-timeout",
			nil,
			nil,
			cloudthinker.BodyOf(testPayload{Value: "run"}),
			opts,
		)
		var netErr *cloudthinker.NetworkError
		if !errors.As(reqErr, &netErr) || !netErr.TimedOut || !netErr.UnknownOutcome {
			t.Fatalf("expected timed-out unknown-outcome NetworkError, got %T: %v", reqErr, reqErr)
		}
		if timeoutHits.Load() != 1 {
			t.Fatalf("expected 1 hit, got %d", timeoutHits.Load())
		}
	})

	t.Run("explicit pre-execution 429 still retries", func(t *testing.T) {
		resp, reqErr := cloudthinker.Fetch[testPayload](
			context.Background(),
			client,
			http.MethodPost,
			"/v1/workspaces/{workspace_id}/dispatch-429",
			nil,
			nil,
			cloudthinker.BodyOf(testPayload{Value: "run"}),
			opts,
		)
		if reqErr != nil {
			t.Fatalf("expected retry success after 429, got: %v", reqErr)
		}
		if resp.Data.Value != "ok-after-429" || rateLimitHits.Load() != 2 {
			t.Fatalf("unexpected result=%+v hits=%d", resp.Data, rateLimitHits.Load())
		}
	})
}

func TestSurfaceProfileConfirmHandlerAndParsing(t *testing.T) {
	t.Parallel()

	t.Run("ParseClientSurface table", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			input   string
			want    cloudthinker.ClientSurface
			wantErr bool
		}{
			{input: "api", want: cloudthinker.SurfaceAPI},
			{input: "CLI", want: cloudthinker.SurfaceCLI},
			{input: "mcp", want: cloudthinker.SurfaceMCP},
			{input: "desktop", want: cloudthinker.SurfaceDesktop},
			{input: "cicd", want: cloudthinker.SurfaceCICD},
			{input: "ci_cd", want: cloudthinker.SurfaceCICD},
			{input: "ci-cd", want: cloudthinker.SurfaceCICD},
			{input: "embed", want: cloudthinker.SurfaceEmbed},
			{input: "mobile", want: cloudthinker.SurfaceMobile},
			{input: "unknown", wantErr: true},
		}
		for _, tc := range cases {
			got, err := cloudthinker.ParseClientSurface(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.input)
				}
				continue
			}
			if err != nil || got != tc.want {
				t.Fatalf("ParseClientSurface(%q) = (%q, %v), want %q", tc.input, got, err, tc.want)
			}
		}
	})

	var hits atomic.Int64
	var capturedUA atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(cloudthinker.SurfaceHeader) != "desktop" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		capturedUA.Store(r.Header.Get("User-Agent"))
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"done"}`))
	}))
	defer server.Close()

	var allowCalls atomic.Int64
	clientAllow, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithSurface(
			cloudthinker.NewSurfaceProfile(cloudthinker.SurfaceDesktop).
				WithApp("CloudThinkerDesktop (beta)\r\n", "1.2.3"),
		),
		cloudthinker.WithConfirmHandler(cloudthinker.ConfirmFunc(
			func(_ context.Context, req cloudthinker.ConfirmRequest) (cloudthinker.ConfirmDecision, error) {
				allowCalls.Add(1)
				if req.Surface != cloudthinker.SurfaceDesktop || req.Method != http.MethodPost {
					return cloudthinker.ConfirmDeny, nil
				}
				return cloudthinker.ConfirmAllow, nil
			},
		)),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = clientAllow.Close() }()

	resp, err := cloudthinker.Fetch[testPayload](
		context.Background(),
		clientAllow,
		http.MethodPost,
		"/v1/workspaces/{workspace_id}/act",
		nil,
		nil,
		cloudthinker.BodyOf(testPayload{Value: "go"}),
		&cloudthinker.WriteOptions{},
	)
	if err != nil {
		t.Fatalf("allowed write failed: %v", err)
	}
	if resp.Data.Value != "done" || allowCalls.Load() != 1 || hits.Load() != 1 {
		t.Fatalf("unexpected allow flow state")
	}
	ua, ok := capturedUA.Load().(string)
	if !ok || !strings.Contains(ua, "surface=desktop") || !strings.Contains(ua, "CloudThinkerDesktopbeta/1.2.3") {
		t.Fatalf("unexpected sanitized User-Agent: %q", ua)
	}

	var denyCalls atomic.Int64
	clientDeny, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithSurface(cloudthinker.NewSurfaceProfile(cloudthinker.SurfaceMobile)),
		cloudthinker.WithConfirmHandler(cloudthinker.ConfirmFunc(
			func(_ context.Context, _ cloudthinker.ConfirmRequest) (cloudthinker.ConfirmDecision, error) {
				denyCalls.Add(1)
				return cloudthinker.ConfirmDeny, nil
			},
		)),
	)
	if err != nil {
		t.Fatalf("New deny client failed: %v", err)
	}
	defer func() { _ = clientDeny.Close() }()

	// Verify confirmation still fires even when WriteOptions is nil.
	_, denyErr := clientDeny.RawRequest(
		context.Background(),
		http.MethodPost,
		"/v1/workspaces/{workspace_id}/act",
		nil,
		nil,
		cloudthinker.BodyOf(testPayload{Value: "go"}),
		nil,
	)
	var declined *cloudthinker.ConfirmationDeclinedError
	if !errors.As(denyErr, &declined) {
		t.Fatalf("expected *ConfirmationDeclinedError, got %T: %v", denyErr, denyErr)
	}
	if denyCalls.Load() != 1 || hits.Load() != 1 {
		t.Fatalf("expected deny to block before network (denyCalls=%d, hits=%d)", denyCalls.Load(), hits.Load())
	}

	// Default client has SurfaceAPI and no confirmation hook (ADR-0172).
	defaultClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_abc"),
	)
	if err != nil {
		t.Fatalf("New default client failed: %v", err)
	}
	defer func() { _ = defaultClient.Close() }()
	if defaultClient.Surface().Surface != cloudthinker.SurfaceAPI || defaultClient.Surface().HasConfirmHandler() {
		t.Fatalf("unexpected default surface profile: %+v", defaultClient.Surface())
	}
}

func TestPaginationClassicPagerAndModernIterSeq2(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/public/v1/workspaces/ws-1/items" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("limit") != "2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("cursor") {
		case "":
			w.Header().Set("X-Request-ID", "req-page-1")
			_, _ = w.Write([]byte(`{"items":[{"id":"1","name":"one"},{"id":"2","name":"two"}],"next_cursor":"page-2"}`))
		case "page-2":
			w.Header().Set("X-Request-ID", "req-page-2")
			_, _ = w.Write([]byte(`{"items":[{"id":"3","name":"three"}],"next_cursor":null}`))
		case "fail-next":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":"internal","category":"internal","message":"boom","retryable":false}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	query := []cloudthinker.QueryParam{{Name: "limit", Value: "2"}}

	t.Run("manual Page.Next", func(t *testing.T) {
		first, err := cloudthinker.FetchPage[testItem](
			context.Background(),
			client,
			http.MethodGet,
			"/v1/workspaces/{workspace_id}/items",
			nil,
			query,
			nil,
		)
		if err != nil {
			t.Fatalf("FetchPage failed: %v", err)
		}
		if len(first.Items) != 2 || !first.HasMore || first.NextCursor != "page-2" {
			t.Fatalf("unexpected first page: %+v", first)
		}
		second, err := first.Next(context.Background())
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if second == nil || len(second.Items) != 1 || second.Items[0].ID != "3" || second.HasMore {
			t.Fatalf("unexpected second page: %+v", second)
		}
		third, err := second.Next(context.Background())
		if err != nil || third != nil {
			t.Fatalf("expected (nil, nil) after last page, got (%+v, %v)", third, err)
		}
	})

	t.Run("classic Pager Next/Value/Err", func(t *testing.T) {
		first, err := cloudthinker.FetchPage[testItem](
			context.Background(),
			client,
			http.MethodGet,
			"/v1/workspaces/{workspace_id}/items",
			nil,
			query,
			nil,
		)
		if err != nil {
			t.Fatalf("FetchPage failed: %v", err)
		}
		pager := first.Pager()
		var ids []string
		for pager.Next(context.Background()) {
			ids = append(ids, pager.Value().ID)
		}
		if err := pager.Err(); err != nil {
			t.Fatalf("pager returned error: %v", err)
		}
		if strings.Join(ids, ",") != "1,2,3" {
			t.Fatalf("expected ids 1,2,3, got %v", ids)
		}
	})

	t.Run("modern Go 1.23+ Page.All iter.Seq2", func(t *testing.T) {
		first, err := cloudthinker.FetchPage[testItem](
			context.Background(),
			client,
			http.MethodGet,
			"/v1/workspaces/{workspace_id}/items",
			nil,
			query,
			nil,
		)
		if err != nil {
			t.Fatalf("FetchPage failed: %v", err)
		}
		var ids []string
		for item, iterErr := range first.All(context.Background()) {
			if iterErr != nil {
				t.Fatalf("unexpected iter error: %v", iterErr)
			}
			ids = append(ids, item.ID)
		}
		if strings.Join(ids, ",") != "1,2,3" {
			t.Fatalf("expected ids 1,2,3, got %v", ids)
		}
	})

	t.Run("modern Go 1.23+ early break stops fetching", func(t *testing.T) {
		first, err := cloudthinker.FetchPage[testItem](
			context.Background(),
			client,
			http.MethodGet,
			"/v1/workspaces/{workspace_id}/items",
			nil,
			query,
			nil,
		)
		if err != nil {
			t.Fatalf("FetchPage failed: %v", err)
		}
		var ids []string
		for item, iterErr := range first.Pager().All(context.Background()) {
			if iterErr != nil {
				t.Fatalf("unexpected iter error: %v", iterErr)
			}
			ids = append(ids, item.ID)
			if len(ids) == 2 {
				break
			}
		}
		if strings.Join(ids, ",") != "1,2" {
			t.Fatalf("expected early break at 1,2, got %v", ids)
		}
	})
}

func TestAPIErrorWireFieldsOpenCategoriesAndHelpers(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", "req-err-1")
		switch r.URL.Path {
		case "/api/public/v1/token":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{
				"error": {
					"code": "blocked_by_policy",
					"category": "future_custom_category",
					"message": "Action blocked.",
					"action": "request_approval",
					"action_target": "policy-42",
					"owner": "workspace_admin",
					"recovery": "Ask an admin to update policy.",
					"outcome": "blocked",
					"retryable": false,
					"details": {"policy_id": "p-42"},
					"field_errors": [
						{"path": ["body", 0, "cmd"], "code": "denied", "message": "not allowed"}
					]
				}
			}`))
		case "/api/public/v1/status/400":
			w.WriteHeader(http.StatusBadRequest)
		case "/api/public/v1/status/401":
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/public/v1/status/404":
			w.WriteHeader(http.StatusNotFound)
		case "/api/public/v1/status/409":
			w.WriteHeader(http.StatusConflict)
		case "/api/public/v1/status/429":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/api/public/v1/status/500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	_, err = client.Token().Get(context.Background())
	apiErr, ok := cloudthinker.AsAPIError(err)
	if !ok {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if !cloudthinker.IsForbidden(err) {
		t.Fatalf("expected IsForbidden(err) == true")
	}
	if apiErr.StatusCode != http.StatusForbidden ||
		apiErr.Code != "blocked_by_policy" ||
		apiErr.Category != cloudthinker.Category("future_custom_category") ||
		apiErr.Category.IsKnown() ||
		apiErr.RequestID != "req-err-1" ||
		apiErr.Action != "request_approval" ||
		apiErr.ActionTarget != "policy-42" ||
		apiErr.Owner != "workspace_admin" ||
		apiErr.Recovery != "Ask an admin to update policy." ||
		apiErr.Outcome != "blocked" ||
		apiErr.Retryable ||
		!strings.Contains(apiErr.Error(), "req-err-1") ||
		len(apiErr.Details) == 0 ||
		apiErr.Headers.Get("X-Request-ID") != "req-err-1" {
		t.Fatalf("unexpected decoded APIError: %+v", apiErr)
	}
	if len(apiErr.Fields) != 1 || len(apiErr.Fields[0].Path) != 3 {
		t.Fatalf("unexpected field errors: %+v", apiErr.Fields)
	}
	if apiErr.Fields[0].Path[0].String() != "body" ||
		!apiErr.Fields[0].Path[1].IsIndex || apiErr.Fields[0].Path[1].Index != 0 ||
		apiErr.Fields[0].Path[2].String() != "cmd" {
		t.Fatalf("unexpected field path segments: %+v", apiErr.Fields[0].Path)
	}

	helperCases := []struct {
		name  string
		path  string
		check func(error) bool
	}{
		{name: "400 IsBadRequest", path: "/v1/status/400", check: cloudthinker.IsBadRequest},
		{name: "401 IsUnauthorized", path: "/v1/status/401", check: cloudthinker.IsUnauthorized},
		{name: "404 IsNotFound", path: "/v1/status/404", check: cloudthinker.IsNotFound},
		{name: "409 IsConflict", path: "/v1/status/409", check: cloudthinker.IsConflict},
		{name: "429 IsRateLimited", path: "/v1/status/429", check: cloudthinker.IsRateLimited},
		{name: "500 IsInternalServerError", path: "/v1/status/500", check: cloudthinker.IsInternalServerError},
	}
	for _, tc := range helperCases {
		t.Run(tc.name, func(t *testing.T) {
			_, reqErr := client.RawRequest(context.Background(), http.MethodGet, tc.path, nil, nil, nil, nil)
			if !tc.check(reqErr) {
				t.Fatalf("expected helper %s to match error %v", tc.name, reqErr)
			}
		})
	}
}

func TestNoContent204AndDecodeError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/public/v1/empty":
			w.Header().Set("X-Request-ID", "req-204")
			w.WriteHeader(http.StatusNoContent)
		case "/api/public/v1/corrupt":
			w.Header().Set("X-Request-ID", "req-bad-json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"not_valid_json":`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_abc"),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	resp, err := cloudthinker.Fetch[testPayload](context.Background(), client, http.MethodDelete, "/v1/empty", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("expected 204 No Content to succeed, got: %v", err)
	}
	if resp.Meta.StatusCode != http.StatusNoContent || resp.Meta.RequestID != "req-204" || resp.Data.Value != "" {
		t.Fatalf("unexpected 204 response: %+v", resp)
	}

	_, err = client.RawRequest(context.Background(), http.MethodGet, "/v1/corrupt", nil, nil, nil, nil)
	var decErr *cloudthinker.DecodeError
	if !errors.As(err, &decErr) || decErr.Unwrap() == nil || decErr.RequestID != "req-bad-json" {
		t.Fatalf("expected *DecodeError with wrapped cause, got %T: %v", err, err)
	}
}

func TestBodyReadFailureRetriesOnlyUnderStandardPolicy(t *testing.T) {
	t.Parallel()

	spawnTruncatedServer := func(t *testing.T, maxConns int) (string, *atomic.Int64, func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen failed: %v", err)
		}
		var hits atomic.Int64
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range maxConns {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				total := 0
				for total < len(buf) {
					n, readErr := conn.Read(buf[total:])
					if n > 0 {
						total += n
						if bytes.Contains(buf[:total], []byte("\r\n\r\n")) {
							break
						}
					}
					if readErr != nil {
						break
					}
				}
				hits.Add(1)
				if idx == 0 {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{\"value\":\"trunc")
				} else {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"value\":\"ok\"}")
				}
				_ = conn.Close()
			}
		}()
		cleanup := func() {
			_ = ln.Close()
			wg.Wait()
		}
		return fmt.Sprintf("http://%s/api/public", ln.Addr().String()), &hits, cleanup
	}

	stdURL, stdHits, stdCleanup := spawnTruncatedServer(t, 2)
	defer stdCleanup()

	stdClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(stdURL),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(2),
	)
	if err != nil {
		t.Fatalf("New standard client failed: %v", err)
	}
	defer func() { _ = stdClient.Close() }()

	resp, err := cloudthinker.Fetch[testPayload](context.Background(), stdClient, http.MethodGet, "/v1/token", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("expected standard retry to recover from truncated body, got: %v", err)
	}
	if resp.Data.Value != "ok" || stdHits.Load() != 2 {
		t.Fatalf("unexpected standard result=%+v hits=%d", resp.Data, stdHits.Load())
	}

	strictURL, strictHits, strictCleanup := spawnTruncatedServer(t, 1)
	defer strictCleanup()

	strictClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(strictURL),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(2),
	)
	if err != nil {
		t.Fatalf("New strict client failed: %v", err)
	}
	defer func() { _ = strictClient.Close() }()

	_, err = strictClient.RawRequest(
		context.Background(),
		http.MethodPost,
		"/v1/workspaces/{workspace_id}/dispatch",
		nil,
		nil,
		nil,
		cloudthinker.NoAutoRetryOnUnknownOutcome(),
	)
	var netErr *cloudthinker.NetworkError
	if !errors.As(err, &netErr) || !netErr.UnknownOutcome {
		t.Fatalf("expected unknown-outcome *NetworkError, got %T: %v", err, err)
	}
	if strictHits.Load() != 1 {
		t.Fatalf("expected 1 hit under strict policy, got %d", strictHits.Load())
	}
}

func TestWaitForExecution(t *testing.T) {
	t.Parallel()

	t.Run("cursor streaming stops on awaiting_approval", func(t *testing.T) {
		t.Parallel()
		var step atomic.Int64
		var updates int
		res, err := cloudthinker.WaitForExecution(
			context.Background(),
			cloudthinker.ExecutionWaitConfig{
				InitialInterval: 5 * time.Millisecond,
				MaxInterval:     10 * time.Millisecond,
				BackoffFactor:   1.5,
				Timeout:         2 * time.Second,
				MaxPolls:        10,
			},
			func(_ context.Context, cursor string) (cloudthinker.ExecutionPollResult[int64], error) {
				n := step.Add(1)
				if n == 1 {
					if cursor != "" {
						return cloudthinker.ExecutionPollResult[int64]{}, fmt.Errorf("expected empty first cursor, got %q", cursor)
					}
					return cloudthinker.ExecutionPollResult[int64]{
						State:      cloudthinker.ExecutionRunning,
						NextCursor: "c1",
						Payload:    n,
						Meta:       cloudthinker.Meta{StatusCode: 200, RequestID: "r1"},
					}, nil
				}
				if cursor != "c1" {
					return cloudthinker.ExecutionPollResult[int64]{}, fmt.Errorf("expected cursor c1, got %q", cursor)
				}
				return cloudthinker.ExecutionPollResult[int64]{
					State:      cloudthinker.ExecutionAwaitingApproval,
					NextCursor: "c2",
					Payload:    n,
					Meta:       cloudthinker.Meta{StatusCode: 200, RequestID: "r2"},
				}, nil
			},
			func(_ cloudthinker.ExecutionPollUpdate[int64]) {
				updates++
			},
		)
		if err != nil {
			t.Fatalf("WaitForExecution failed: %v", err)
		}
		if res.StopReason != cloudthinker.ExecutionStopTerminal ||
			res.TerminalState != cloudthinker.ExecutionAwaitingApproval ||
			res.FinalUpdate == nil ||
			res.FinalUpdate.Poll != 2 ||
			updates != 2 {
			t.Fatalf("unexpected wait result: %+v updates=%d", res, updates)
		}
	})

	t.Run("pre-cancelled context makes zero fetch calls", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var calls atomic.Int64
		res, err := cloudthinker.WaitForExecution(
			ctx,
			cloudthinker.DefaultExecutionWaitConfig(),
			func(_ context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
				calls.Add(1)
				return cloudthinker.ExecutionPollResult[int]{State: cloudthinker.ExecutionRunning}, nil
			},
			nil,
		)
		if err != nil {
			t.Fatalf("WaitForExecution failed: %v", err)
		}
		if res.StopReason != cloudthinker.ExecutionStopCancelled || res.FinalUpdate != nil || calls.Load() != 0 {
			t.Fatalf("unexpected cancel result: %+v calls=%d", res, calls.Load())
		}
	})

	t.Run("bounds in-flight fetch by timeout and cancel", func(t *testing.T) {
		t.Parallel()
		timeoutRes, err := cloudthinker.WaitForExecution(
			context.Background(),
			cloudthinker.ExecutionWaitConfig{
				InitialInterval: 5 * time.Millisecond,
				MaxInterval:     10 * time.Millisecond,
				Timeout:         40 * time.Millisecond,
			},
			func(fetchCtx context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
				<-fetchCtx.Done()
				return cloudthinker.ExecutionPollResult[int]{}, fetchCtx.Err()
			},
			nil,
		)
		if err != nil {
			t.Fatalf("WaitForExecution timeout failed: %v", err)
		}
		if timeoutRes.StopReason != cloudthinker.ExecutionStopTimedOut || timeoutRes.FinalUpdate != nil {
			t.Fatalf("expected timed_out with nil final update, got %+v", timeoutRes)
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()
		cancelRes, err := cloudthinker.WaitForExecution(
			ctx,
			cloudthinker.ExecutionWaitConfig{
				InitialInterval: 5 * time.Millisecond,
				MaxInterval:     10 * time.Millisecond,
				Timeout:         5 * time.Second,
			},
			func(fetchCtx context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
				<-fetchCtx.Done()
				return cloudthinker.ExecutionPollResult[int]{}, fetchCtx.Err()
			},
			nil,
		)
		if err != nil {
			t.Fatalf("WaitForExecution cancel failed: %v", err)
		}
		if cancelRes.StopReason != cloudthinker.ExecutionStopCancelled || cancelRes.FinalUpdate != nil {
			t.Fatalf("expected cancelled with nil final update, got %+v", cancelRes)
		}
	})

	t.Run("clamps huge NaN and Inf backoff without panicking", func(t *testing.T) {
		t.Parallel()
		factors := []float64{1e20, math.NaN(), math.Inf(1), -2.0}
		for _, factor := range factors {
			var calls atomic.Int64
			res, err := cloudthinker.WaitForExecution(
				context.Background(),
				cloudthinker.ExecutionWaitConfig{
					InitialInterval: 2 * time.Millisecond,
					MaxInterval:     5 * time.Millisecond,
					BackoffFactor:   factor,
					Timeout:         2 * time.Second,
				},
				func(_ context.Context, _ string) (cloudthinker.ExecutionPollResult[int64], error) {
					n := calls.Add(1)
					state := cloudthinker.ExecutionRunning
					if n >= 2 {
						state = cloudthinker.ExecutionSucceeded
					}
					return cloudthinker.ExecutionPollResult[int64]{State: state, Payload: n}, nil
				},
				nil,
			)
			if err != nil {
				t.Fatalf("factor %v failed: %v", factor, err)
			}
			if res.StopReason != cloudthinker.ExecutionStopTerminal || res.TerminalState != cloudthinker.ExecutionSucceeded {
				t.Fatalf("factor %v unexpected result: %+v", factor, res)
			}
		}
	})
}

func TestGeneratedConnectionsOperationsAndOperationTable(t *testing.T) {
	t.Parallel()

	ops := cloudthinker.Operations()
	if len(ops) < 83 {
		t.Fatalf("expected at least 83 generated operations, got %d", len(ops))
	}
	seenIDs := make(map[string]struct{}, len(ops))
	for _, op := range ops {
		if _, dup := seenIDs[op.ID]; dup {
			t.Fatalf("duplicate generated operation %q", op.ID)
		}
		seenIDs[op.ID] = struct{}{}
	}
	expectedOps := []string{
		"token.get",
		"connections.targets.list",
		"connections.reads.create",
		"connections.executions.get",
		"connections.executions.cancel",
		"connections.writes.create",
		"connections.writes.resume",
		"library.items.list",
		"library.items.get",
		"library.items.create",
		"library.items.update",
	}
	for _, id := range expectedOps {
		if _, ok := cloudthinker.OperationByID(id); !ok {
			t.Fatalf("missing generated operation %q", id)
		}
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(cloudthinker.SurfaceHeader) != "cli" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/targets":
			_, _ = w.Write([]byte(`{"items":[{"id":"conn-1","name":"pg-main"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/reads":
			_, _ = w.Write([]byte(`{"value":"read-ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/executions/exec-1" && r.URL.Query().Get("since") == "12":
			_, _ = w.Write([]byte(`{"value":"running"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/executions/exec-1/cancel":
			_, _ = w.Write([]byte(`{"value":"cancelled"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/writes":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"value":"awaiting_approval"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/public/v1/workspaces/ws-1/connections/writes/exec-w1/resume":
			_, _ = w.Write([]byte(`{"value":"resumed"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithSurface(cloudthinker.NewSurfaceProfile(cloudthinker.SurfaceCLI)),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	type targetList struct {
		Items []testItem `json:"items"`
	}

	rawTargets, err := client.Connections().Targets().List(context.Background())
	if err != nil {
		t.Fatalf("Targets.List failed: %v", err)
	}
	targets, err := cloudthinker.DecodeResponse[targetList](rawTargets)
	if err != nil || len(targets.Data.Items) != 1 || targets.Data.Items[0].ID != "conn-1" {
		t.Fatalf("unexpected targets: %+v err=%v", targets, err)
	}

	safeOpts := cloudthinker.NoAutoRetryOnUnknownOutcome()
	rawRead, err := client.Connections().Reads().Create(context.Background(), cloudthinker.BodyOf(testPayload{Value: "SELECT 1"}), safeOpts)
	if err != nil {
		t.Fatalf("Reads.Create failed: %v", err)
	}
	readResp, err := cloudthinker.DecodeResponse[testPayload](rawRead)
	if err != nil || readResp.Data.Value != "read-ok" {
		t.Fatalf("unexpected readResp: %+v err=%v", readResp, err)
	}

	rawPoll, err := client.Connections().Executions().Get(
		context.Background(),
		"exec-1",
		&cloudthinker.ConnectionsExecutionsGetQuery{Since: cloudthinker.Ptr[int64](12)},
	)
	if err != nil {
		t.Fatalf("Executions.Get failed: %v", err)
	}
	pollResp, err := cloudthinker.DecodeResponse[testPayload](rawPoll)
	if err != nil || pollResp.Data.Value != "running" {
		t.Fatalf("unexpected pollResp: %+v err=%v", pollResp, err)
	}

	rawCancel, err := client.Connections().Executions().Cancel(context.Background(), "exec-1", safeOpts)
	if err != nil {
		t.Fatalf("Executions.Cancel failed: %v", err)
	}
	cancelResp, err := cloudthinker.DecodeResponse[testPayload](rawCancel)
	if err != nil || cancelResp.Data.Value != "cancelled" {
		t.Fatalf("unexpected cancelResp: %+v err=%v", cancelResp, err)
	}

	rawWrite, err := client.Connections().Writes().Create(context.Background(), cloudthinker.BodyOf(testPayload{Value: "UPDATE t SET a=1"}), safeOpts)
	if err != nil {
		t.Fatalf("Writes.Create failed: %v", err)
	}
	writeResp, err := cloudthinker.DecodeResponse[testPayload](rawWrite)
	if err != nil || writeResp.Data.Value != "awaiting_approval" || writeResp.Meta.StatusCode != http.StatusAccepted {
		t.Fatalf("unexpected writeResp: %+v err=%v", writeResp, err)
	}

	rawResume, err := client.Connections().Writes().Resume(context.Background(), "exec-w1", cloudthinker.BodyOf(testPayload{Value: "sha256:def"}), safeOpts)
	if err != nil {
		t.Fatalf("Writes.Resume failed: %v", err)
	}
	resumeResp, err := cloudthinker.DecodeResponse[testPayload](rawResume)
	if err != nil || resumeResp.Data.Value != "resumed" {
		t.Fatalf("unexpected resumeResp: %+v err=%v", resumeResp, err)
	}
}

func TestSecretRedactionInFmtAndSlog(t *testing.T) {
	t.Parallel()

	const (
		secretStatic  = "ct_sat_SUPER_SECRET_STATIC_TOKEN_9999"
		secretAccess  = "ct_oat_SUPER_SECRET_ACCESS_TOKEN_8888"
		secretRefresh = "ct_ort_SUPER_SECRET_REFRESH_TOKEN_7777"
	)

	tokens := cloudthinker.Tokens{
		Access:    secretAccess,
		Refresh:   secretRefresh,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	oauthCfg := cloudthinker.OAuthConfig{
		Access:    secretAccess,
		Refresh:   secretRefresh,
		ClientID:  "cli-app",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	staticClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
		cloudthinker.WithToken(secretStatic),
		cloudthinker.WithWorkspace("ws-redact"),
	)
	if err != nil {
		t.Fatalf("New static client failed: %v", err)
	}
	defer func() { _ = staticClient.Close() }()

	oauthClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL("https://app.cloudthinker.io/api/public"),
		cloudthinker.WithOAuth(oauthCfg),
	)
	if err != nil {
		t.Fatalf("New oauth client failed: %v", err)
	}
	defer func() { _ = oauthClient.Close() }()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info(
		"sdk state",
		"static_client", staticClient,
		"oauth_client", oauthClient,
		"tokens", tokens,
		"oauth_cfg", oauthCfg,
	)

	allOutputs := strings.Join([]string{
		fmt.Sprint(staticClient),
		fmt.Sprintf("%#v", staticClient),
		fmt.Sprint(oauthClient),
		fmt.Sprintf("%#v", oauthClient),
		fmt.Sprint(tokens),
		fmt.Sprintf("%#v", tokens),
		fmt.Sprint(oauthCfg),
		fmt.Sprintf("%#v", oauthCfg),
		logBuf.String(),
	}, "\n")

	for _, secret := range []string{secretStatic, secretAccess, secretRefresh} {
		if strings.Contains(allOutputs, secret) {
			t.Fatalf("secret %q leaked in formatted/slog output:\n%s", secret, allOutputs)
		}
	}
	if !strings.Contains(logBuf.String(), "[redacted]") {
		t.Fatalf("expected [redacted] marker in slog JSON output: %s", logBuf.String())
	}

	// Ensure logBuf is valid JSON with expected structured keys.
	var logRecord struct {
		StaticClient struct {
			Workspace string `json:"workspace"`
			Auth      string `json:"auth"`
		} `json:"static_client"`
		Tokens struct {
			Access  string `json:"access"`
			Refresh string `json:"refresh"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(logBuf.Bytes(), &logRecord); err != nil {
		t.Fatalf("slog JSON invalid: %v", err)
	}
	if logRecord.StaticClient.Workspace != "ws-redact" || logRecord.StaticClient.Auth != "[redacted]" {
		t.Fatalf("unexpected static_client slog structure: %+v", logRecord.StaticClient)
	}
	if logRecord.Tokens.Access != "[redacted]" || logRecord.Tokens.Refresh != "[redacted]" {
		t.Fatalf("unexpected tokens slog structure: %+v", logRecord.Tokens)
	}
}

func TestNewFromEnvDefaultHeadersAndWorkspaceScoping(t *testing.T) {
	var seenTrace atomic.Value
	var seenAuth atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTrace.Store(r.Header.Get("X-Trace-ID"))
		seenAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"env-ok"}`))
	}))
	defer server.Close()

	t.Setenv("CLOUDTHINKER_TOKEN", "ct_sat_env_token")
	t.Setenv("CLOUDTHINKER_URL", server.URL+"/api/public")
	t.Setenv("CLOUDTHINKER_WORKSPACE", "ws-env")

	extraHeaders := http.Header{}
	extraHeaders.Set("X-Trace-ID", "trace-123")
	extraHeaders.Set("Authorization", "Bearer attacker_override_should_be_ignored")

	client, err := cloudthinker.NewFromEnv(
		cloudthinker.WithDefaultHeaders(extraHeaders),
	)
	if err != nil {
		t.Fatalf("NewFromEnv failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if client.WorkspaceID() != "ws-env" {
		t.Fatalf("expected workspace ws-env, got %q", client.WorkspaceID())
	}

	scoped, err := client.Workspace("ws-other")
	if err != nil {
		t.Fatalf("Workspace failed: %v", err)
	}
	if scoped.WorkspaceID() != "ws-other" || client.WorkspaceID() != "ws-env" {
		t.Fatalf("workspace scoping mutated parent: parent=%q child=%q", client.WorkspaceID(), scoped.WorkspaceID())
	}

	raw, err := scoped.Token().Get(context.Background())
	if err != nil {
		t.Fatalf("Token.Get failed: %v", err)
	}
	resp, err := cloudthinker.DecodeResponse[testPayload](raw)
	if err != nil || resp.Data.Value != "env-ok" {
		t.Fatalf("unexpected response: %+v err=%v", resp, err)
	}
	if got, _ := seenTrace.Load().(string); got != "trace-123" {
		t.Fatalf("expected custom default header X-Trace-ID=trace-123, got %q", got)
	}
	if got, _ := seenAuth.Load().(string); got != "Bearer ct_sat_env_token" {
		t.Fatalf("expected SDK Authorization header to take precedence, got %q", got)
	}
}

type failingSaveStore struct {
	failOnce atomic.Bool
}

func (s *failingSaveStore) Load(_ context.Context) (cloudthinker.Tokens, error) {
	return cloudthinker.Tokens{}, nil
}

func (s *failingSaveStore) Save(_ context.Context, _ cloudthinker.Tokens) error {
	if s.failOnce.CompareAndSwap(true, false) {
		return errors.New("disk full")
	}
	return nil
}

func TestGoCodeReviewRegressions(t *testing.T) {
	t.Run("dot_segment_path_refused", func(t *testing.T) {
		var hit atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hit.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client, err := cloudthinker.New(
			cloudthinker.WithToken("ct_sat_dot_guard"),
			cloudthinker.WithBaseURL(server.URL+"/api/public"),
		)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		_, err = client.RawRequest(context.Background(), http.MethodGet, "/../admin", nil, nil, nil, nil)
		var cfgErr *cloudthinker.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected ConfigError for dot segment, got %v", err)
		}
		if hit.Load() != 0 {
			t.Fatalf("expected zero HTTP requests for dot-segment path, got %d", hit.Load())
		}
	})

	t.Run("retains_rotated_tokens_when_store_save_fails", func(t *testing.T) {
		var refreshCount atomic.Int32
		var seenAuth atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/oauth/token" {
				refreshCount.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"ct_oat_rotated","refresh_token":"ct_ort_rotated","expires_in":3600}`))
				return
			}
			seenAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"after-save-fail"}`))
		}))
		defer server.Close()

		store := &failingSaveStore{}
		store.failOnce.Store(true)
		client, err := cloudthinker.New(
			cloudthinker.WithBaseURL(server.URL+"/api/public"),
			cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
				ClientID:  "cid",
				Access:    "ct_oat_stale",
				Refresh:   "ct_ort_initial",
				ExpiresAt: time.Now().Add(-time.Minute),
				Store:     store,
			}),
		)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		// First call rotates tokens server-side, then TokenStore.Save fails.
		if _, err := client.Token().Get(context.Background()); err == nil {
			t.Fatalf("expected TokenStore.Save error on first call")
		}
		// Second call MUST reuse the in-memory rotated token instead of replaying ct_ort_initial.
		raw, err := client.Token().Get(context.Background())
		if err != nil {
			t.Fatalf("second call should succeed with retained rotated token, got %v", err)
		}
		resp, err := cloudthinker.DecodeResponse[testPayload](raw)
		if err != nil || resp.Data.Value != "after-save-fail" {
			t.Fatalf("unexpected response: %+v err=%v", resp, err)
		}
		if refreshCount.Load() != 1 {
			t.Fatalf("expected exactly 1 refresh exchange, got %d", refreshCount.Load())
		}
		if got, _ := seenAuth.Load().(string); got != "Bearer ct_oat_rotated" {
			t.Fatalf("expected Bearer ct_oat_rotated, got %q", got)
		}
	})

	t.Run("new_from_env_allows_explicit_oauth_when_token_env_set", func(t *testing.T) {
		t.Setenv("CLOUDTHINKER_TOKEN", "ct_sat_should_be_ignored")
		t.Setenv("CLOUDTHINKER_URL", "https://example.com/api/public")
		client, err := cloudthinker.NewFromEnv(
			cloudthinker.WithOAuth(cloudthinker.OAuthConfig{
				ClientID:  "cid",
				Access:    "ct_oat_explicit",
				Refresh:   "ct_ort_explicit",
				ExpiresAt: time.Now().Add(time.Hour),
			}),
		)
		if err != nil {
			t.Fatalf("NewFromEnv with WithOAuth should not conflict with CLOUDTHINKER_TOKEN: %v", err)
		}
		_ = client.Close()
	})

	t.Run("path_params_with_spaces_percent_and_unicode_are_not_double_escaped", func(t *testing.T) {
		var seenRawURI atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenRawURI.Store(r.RequestURI)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"escaped-ok"}`))
		}))
		defer server.Close()

		client, err := cloudthinker.New(
			cloudthinker.WithToken("ct_sat_escape_test"),
			cloudthinker.WithBaseURL(server.URL+"/api/public"),
			cloudthinker.WithWorkspace("ws-1"),
		)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}

		cases := []struct {
			name     string
			param    string
			wantPath string
		}{
			{name: "space", param: "a b", wantPath: "/api/public/v1/workspaces/ws-1/items/a%20b"},
			{name: "percent", param: "100%", wantPath: "/api/public/v1/workspaces/ws-1/items/100%25"},
			{name: "unicode", param: "tên", wantPath: "/api/public/v1/workspaces/ws-1/items/t%C3%AAn"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := client.RawRequest(
					context.Background(),
					http.MethodGet,
					"/v1/workspaces/{workspace_id}/items/{item_id}",
					[]cloudthinker.PathParam{{Name: "item_id", Value: tc.param}},
					nil,
					nil,
					nil,
				)
				if err != nil {
					t.Fatalf("RawRequest failed: %v", err)
				}
				got, _ := seenRawURI.Load().(string)
				if got != tc.wantPath {
					t.Fatalf("wire RequestURI = %q, want %q", got, tc.wantPath)
				}
			})
		}

		// Encoded dot-segment traversal must also be refused.
		_, err = client.RawRequest(context.Background(), http.MethodGet, "/%2e%2e/admin", nil, nil, nil, nil)
		var cfgErr *cloudthinker.ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("expected ConfigError for encoded dot segment, got %v", err)
		}
	})
}

func TestExecutionCursorNeverRegresses(t *testing.T) {
	replies := []string{"9", "10", "09", "", "11", "1"}
	want := []string{"", "9", "10", "10", "10", "11", "11"}
	step := 0
	result, err := cloudthinker.WaitForExecution(
		context.Background(),
		cloudthinker.ExecutionWaitConfig{InitialInterval: time.Millisecond, MaxPolls: len(replies)},
		func(_ context.Context, cursor string) (cloudthinker.ExecutionPollResult[int], error) {
			if cursor != want[step] {
				t.Fatalf("poll %d got %q, want %q", step, cursor, want[step])
			}
			next := replies[step]
			step++
			state := cloudthinker.ExecutionRunning
			if step == len(replies) {
				state = cloudthinker.ExecutionSucceeded
			}
			return cloudthinker.ExecutionPollResult[int]{State: state, NextCursor: next}, nil
		},
		func(update cloudthinker.ExecutionPollUpdate[int]) {
			if update.Cursor != want[step] {
				t.Fatalf("update %d got %q, want %q", step, update.Cursor, want[step])
			}
		},
	)
	if err != nil || result.FinalUpdate == nil || result.FinalUpdate.Cursor != "11" {
		t.Fatalf("unexpected result %v, error %v", result, err)
	}
}

type typedNilResumeBody struct {
	PayloadDigest string `json:"payload_digest,omitempty"`
}

func (b *typedNilResumeBody) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	type alias typedNilResumeBody
	return json.Marshal((*alias)(b))
}

func TestWritesDefaultNoAutoRetryAndClientTimeoutNeverRetriesWrite(t *testing.T) {
	t.Parallel()

	createMeta, ok := cloudthinker.OperationByID("connections.writes.create")
	if !ok || !createMeta.Confirm || createMeta.DefaultRetryPolicy != cloudthinker.RetryNoAutoRetryOnUnknownOutcome {
		t.Fatalf("unexpected writes.create meta: %+v ok=%t", createMeta, ok)
	}
	resumeMeta, ok := cloudthinker.OperationByID("connections.writes.resume")
	if !ok || resumeMeta.DefaultRetryPolicy != cloudthinker.RetryNoAutoRetryOnUnknownOutcome {
		t.Fatalf("unexpected writes.resume meta: %+v ok=%t", resumeMeta, ok)
	}

	var createHits atomic.Int64
	var resumeHits atomic.Int64
	var customTimeoutHits atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/public/v1/workspaces/ws-1/connections/writes":
			createHits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"dependency_unavailable","category":"dependency_unavailable","message":"unknown write","outcome":"unknown","retryable":true}}`))
		case "/api/public/v1/workspaces/ws-1/connections/writes/exec-1/resume":
			n := resumeHits.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"dependency_unavailable","category":"dependency_unavailable","message":"unknown resume","outcome":"unknown","retryable":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"value":"resumed"}`))
		case "/api/public/v1/workspaces/ws-1/custom-timeout-write":
			customTimeoutHits.Add(1)
			time.Sleep(200 * time.Millisecond)
			_, _ = w.Write([]byte(`{"value":"late"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(3),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Default opts=nil on writes.create refuses retry on unknown outcome.
	_, err = client.Connections().Writes().Create(context.Background(), cloudthinker.BodyOf(testPayload{Value: "go"}), nil)
	if apiErr, ok := cloudthinker.AsAPIError(err); !ok || !apiErr.HasUnknownOutcome() {
		t.Fatalf("expected unknown outcome APIError, got %v", err)
	}
	if createHits.Load() != 1 {
		t.Fatalf("expected 1 create hit, got %d", createHits.Load())
	}

	// Default opts=nil on writes.resume refuses retry on unknown outcome.
	_, err = client.Connections().Writes().Resume(context.Background(), "exec-1", nil, nil)
	if apiErr, ok := cloudthinker.AsAPIError(err); !ok || !apiErr.HasUnknownOutcome() {
		t.Fatalf("expected unknown outcome APIError, got %v", err)
	}
	if resumeHits.Load() != 1 {
		t.Fatalf("expected 1 resume hit, got %d", resumeHits.Load())
	}

	// Explicit RetryStandard override allows retrying writes.resume.
	resumeHits.Store(0)
	resp, err := client.Connections().Writes().Resume(
		context.Background(),
		"exec-1",
		nil,
		&cloudthinker.WriteOptions{RetryPolicy: cloudthinker.RetryStandard},
	)
	if err != nil {
		t.Fatalf("expected explicit RetryStandard override to succeed, got %v", err)
	}
	decoded, err := cloudthinker.DecodeResponse[testPayload](resp)
	if err != nil || decoded.Data.Value != "resumed" || resumeHits.Load() != 2 {
		t.Fatalf("unexpected override result: %+v err=%v hits=%d", decoded, err, resumeHits.Load())
	}

	// Even when custom http.Client.Timeout fires (while ctx.Err() == nil) under RetryStandard,
	// write calls MUST NOT auto-retry.
	customClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(3),
		cloudthinker.WithHTTPClient(&http.Client{Timeout: 50 * time.Millisecond}),
	)
	if err != nil {
		t.Fatalf("New customClient failed: %v", err)
	}
	defer func() { _ = customClient.Close() }()

	_, err = customClient.RawRequest(
		context.Background(),
		http.MethodPost,
		"/v1/workspaces/{workspace_id}/custom-timeout-write",
		nil,
		nil,
		cloudthinker.BodyOf(testPayload{Value: "go"}),
		&cloudthinker.WriteOptions{RetryPolicy: cloudthinker.RetryStandard},
	)
	var netErr *cloudthinker.NetworkError
	if !errors.As(err, &netErr) || !netErr.TimedOut || !netErr.UnknownOutcome {
		t.Fatalf("expected timed-out unknown-outcome NetworkError, got %T: %v", err, err)
	}
	if customTimeoutHits.Load() != 1 {
		t.Fatalf("expected 1 hit (no retry on write client timeout), got %d", customTimeoutHits.Load())
	}
}

func TestGoTimeoutPreservesLongerContextDeadlinePerRequestTimeoutAndConnectionFloor(t *testing.T) {
	t.Parallel()

	type readBody struct {
		Targets         []string `json:"targets"`
		Script          string   `json:"script"`
		RunInBackground bool     `json:"run_in_background,omitempty"`
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(140 * time.Millisecond):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"ok"}`))
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	// Client default timeout is 50ms, shorter than the 140ms server delay.
	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
		cloudthinker.WithTimeout(50*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Background ctx without deadline uses client default 50ms -> times out.
	_, err = client.Token().Get(context.Background())
	var netErr *cloudthinker.NetworkError
	if !errors.As(err, &netErr) || !netErr.TimedOut {
		t.Fatalf("expected default 50ms timeout, got %v", err)
	}

	// 2. Explicit client WithTimeout(50ms) is STILL enforced even when ctx has a longer deadline (500ms).
	longCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = client.Token().Get(longCtx)
	if !errors.As(err, &netErr) || !netErr.TimedOut {
		t.Fatalf("explicit client WithTimeout(50ms) must be enforced even with longer ctx deadline, got %v", err)
	}

	// 2b. Default client (no WithTimeout) defers to caller ctx deadline without truncation.
	defaultClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
	)
	if err != nil {
		t.Fatalf("New defaultClient failed: %v", err)
	}
	defer func() { _ = defaultClient.Close() }()
	if _, err := defaultClient.Token().Get(longCtx); err != nil {
		t.Fatalf("default client without WithTimeout should not truncate ctx deadline: %v", err)
	}

	// 3. Per-request CallOption WithCallTimeout overrides client timeout.
	longClient, err := client.WithOptions(cloudthinker.WithCallTimeout(500 * time.Millisecond))
	if err != nil {
		t.Fatalf("WithOptions failed: %v", err)
	}
	if _, err := longClient.Token().Get(context.Background()); err != nil {
		t.Fatalf("WithCallTimeout(500ms) should succeed: %v", err)
	}

	// 4. Sync connections.reads.create and writes.resume get >= 150s floor -> succeed against 140ms delay.
	if _, err := client.Connections().Reads().Create(
		context.Background(),
		cloudthinker.BodyOf(readBody{Targets: []string{"pg-main"}, Script: "SELECT 1"}),
		nil,
	); err != nil {
		t.Fatalf("sync reads.create should apply timeout floor: %v", err)
	}
	if _, err := client.Connections().Writes().Resume(context.Background(), "exec-1", nil, nil); err != nil {
		t.Fatalf("writes.resume should apply timeout floor: %v", err)
	}

	// 5. Background read does NOT get sync floor -> times out at client 50ms.
	_, err = client.Connections().Reads().Create(
		context.Background(),
		cloudthinker.BodyOf(readBody{Targets: []string{"pg-main"}, Script: "SELECT 1", RunInBackground: true}),
		nil,
	)
	if !errors.As(err, &netErr) || !netErr.TimedOut {
		t.Fatalf("expected background read to time out at 50ms, got %v", err)
	}

	// 6. Explicit per-request WriteOptions.WithTimeout overrides floor -> times out at 50ms.
	_, err = client.Connections().Writes().Resume(
		context.Background(),
		"exec-1",
		nil,
		cloudthinker.NoAutoRetryOnUnknownOutcome().WithTimeout(50*time.Millisecond),
	)
	if !errors.As(err, &netErr) || !netErr.TimedOut {
		t.Fatalf("expected explicit per-request timeout to override floor, got %v", err)
	}
}

func TestGoTypedNilResumeAndExecutionApprovedAndPollErrorPreservation(t *testing.T) {
	t.Parallel()

	// 1. Typed-nil json.Marshaler passed to Writes().Resume sends empty body without Content-Type: application/json.
	var seenBody string
	var seenContentType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seenBody = string(raw)
		seenContentType = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"resumed"}`))
	}))
	defer server.Close()

	client, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithWorkspace("ws-1"),
		cloudthinker.WithToken("ct_sat_abc"),
	)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	var typedNil *typedNilResumeBody
	if _, err := client.Connections().Writes().Resume(context.Background(), "exec-1", typedNil, nil); err != nil {
		t.Fatalf("Writes().Resume with typed-nil body failed: %v", err)
	}
	if seenBody != "" || seenContentType != "" {
		t.Fatalf("typed-nil Resume must send empty body and no Content-Type, got body=%q contentType=%q", seenBody, seenContentType)
	}

	// Typed-nil passed to required-body Writes().Create returns *ConfigError.
	_, reqErr := client.Connections().Writes().Create(context.Background(), typedNil, nil)
	var cfgErr *cloudthinker.ConfigError
	if !errors.As(reqErr, &cfgErr) {
		t.Fatalf("expected ConfigError for typed-nil required body, got %v", reqErr)
	}

	// 2. ExecutionApproved is terminal and WaitForExecution rejects negative Timeout while accepting 0 (default).
	if cloudthinker.ParseExecutionState("approved") != cloudthinker.ExecutionApproved || !cloudthinker.ExecutionApproved.IsTerminal() {
		t.Fatalf("expected approved to parse and be terminal")
	}
	_, negErr := cloudthinker.WaitForExecution(
		context.Background(),
		cloudthinker.ExecutionWaitConfig{Timeout: -1 * time.Second},
		func(_ context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
			return cloudthinker.ExecutionPollResult[int]{State: cloudthinker.ExecutionSucceeded}, nil
		},
		nil,
	)
	if !errors.As(negErr, &cfgErr) {
		t.Fatalf("expected ConfigError for negative wait timeout, got %v", negErr)
	}

	approvedRes, err := cloudthinker.WaitForExecution(
		context.Background(),
		cloudthinker.ExecutionWaitConfig{},
		func(_ context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
			return cloudthinker.ExecutionPollResult[int]{
				State:      cloudthinker.ExecutionApproved,
				NextCursor: "42",
				Payload:    7,
			}, nil
		},
		nil,
	)
	if err != nil || approvedRes.StopReason != cloudthinker.ExecutionStopTerminal ||
		approvedRes.TerminalState != cloudthinker.ExecutionApproved ||
		approvedRes.FinalUpdate == nil || approvedRes.FinalUpdate.Cursor != "42" {
		t.Fatalf("unexpected approved wait result: %+v err=%v", approvedRes, err)
	}

	// 3. Transient poll error preserves FinalUpdate and Cursor and unwraps to *APIError.
	pollStep := 0
	partialRes, pollErr := cloudthinker.WaitForExecution(
		context.Background(),
		cloudthinker.ExecutionWaitConfig{InitialInterval: 5 * time.Millisecond, Timeout: 2 * time.Second},
		func(_ context.Context, cursor string) (cloudthinker.ExecutionPollResult[int], error) {
			pollStep++
			if pollStep == 1 {
				return cloudthinker.ExecutionPollResult[int]{
					State:      cloudthinker.ExecutionRunning,
					NextCursor: "10",
					Payload:    1,
				}, nil
			}
			if cursor != "10" {
				t.Fatalf("expected cursor 10, got %q", cursor)
			}
			return cloudthinker.ExecutionPollResult[int]{}, &cloudthinker.APIError{
				StatusCode: http.StatusServiceUnavailable,
				Category:   cloudthinker.CategoryDependencyUnavailable,
				Code:       "dependency_unavailable",
				Message:    "transient 503",
			}
		},
		nil,
	)
	var execPollErr *cloudthinker.ExecutionPollError[int]
	if !errors.As(pollErr, &execPollErr) {
		t.Fatalf("expected *ExecutionPollError, got %T: %v", pollErr, pollErr)
	}
	if execPollErr.Poll != 2 || execPollErr.Cursor != "10" || execPollErr.LastUpdate == nil || execPollErr.LastUpdate.Payload != 1 {
		t.Fatalf("unexpected ExecutionPollError: %+v", execPollErr)
	}
	if partialRes.FinalUpdate == nil || partialRes.FinalUpdate.Cursor != "10" {
		t.Fatalf("expected partialRes.FinalUpdate preserved, got %+v", partialRes)
	}
	if apiErr, ok := cloudthinker.AsAPIError(pollErr); !ok || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected AsAPIError to unwrap ExecutionPollError, got %+v ok=%t", apiErr, ok)
	}

	// Resume cleanly from preserved cursor.
	resumedRes, err := cloudthinker.WaitForExecution(
		context.Background(),
		cloudthinker.ExecutionWaitConfig{
			InitialInterval: 5 * time.Millisecond,
			Timeout:         2 * time.Second,
			InitialCursor:   execPollErr.Cursor,
		},
		func(_ context.Context, cursor string) (cloudthinker.ExecutionPollResult[int], error) {
			if cursor != "10" {
				t.Fatalf("expected initial cursor 10, got %q", cursor)
			}
			return cloudthinker.ExecutionPollResult[int]{
				State:      cloudthinker.ExecutionSucceeded,
				NextCursor: "12",
				Payload:    2,
			}, nil
		},
		nil,
	)
	if err != nil || resumedRes.StopReason != cloudthinker.ExecutionStopTerminal || resumedRes.FinalUpdate.Cursor != "12" {
		t.Fatalf("unexpected resumed wait result: %+v err=%v", resumedRes, err)
	}
}

func TestGoExplicitWithTimeoutEnforcedWithLongerContextAndDefaultNotTruncated(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(450 * time.Millisecond):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"ok"}`))
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	// Explicit New(WithTimeout(150ms)) with a 10s context deadline MUST time out at ~150ms.
	explicitClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
		cloudthinker.WithTimeout(150*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New explicitClient failed: %v", err)
	}
	defer func() { _ = explicitClient.Close() }()

	ctx10s, cancel10s := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel10s()
	start := time.Now()
	_, err = explicitClient.Token().Get(ctx10s)
	elapsed := time.Since(start)
	var netErr *cloudthinker.NetworkError
	if !errors.As(err, &netErr) || !netErr.TimedOut {
		t.Fatalf("expected timed-out *NetworkError for explicit WithTimeout(150ms), got %v", err)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("explicit WithTimeout(150ms) took %v; expected ~150ms (not 10s)", elapsed)
	}

	// Default New() (no WithTimeout) with a 2s context deadline MUST NOT truncate and succeeds.
	defaultClient, err := cloudthinker.New(
		cloudthinker.WithBaseURL(server.URL+"/api/public"),
		cloudthinker.WithToken("ct_sat_abc"),
		cloudthinker.WithRetries(0),
	)
	if err != nil {
		t.Fatalf("New defaultClient failed: %v", err)
	}
	defer func() { _ = defaultClient.Close() }()

	ctx2s, cancel2s := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2s()
	raw, err := defaultClient.Token().Get(ctx2s)
	if err != nil {
		t.Fatalf("default New() with 2s ctx deadline should succeed: %v", err)
	}
	decoded, err := cloudthinker.DecodeResponse[testPayload](raw)
	if err != nil || decoded.Data.Value != "ok" {
		t.Fatalf("unexpected response: %+v err=%v", decoded, err)
	}
}

func TestGoWaitForExecutionNormalizesStates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  cloudthinker.ExecutionState
		want cloudthinker.ExecutionState
	}{
		{name: "completed_alias", raw: cloudthinker.ExecutionState("completed"), want: cloudthinker.ExecutionSucceeded},
		{name: "uppercase_approved", raw: cloudthinker.ExecutionState("APPROVED"), want: cloudthinker.ExecutionApproved},
		{name: "trailing_space_approved", raw: cloudthinker.ExecutionState("approved "), want: cloudthinker.ExecutionApproved},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seenUpdates []cloudthinker.ExecutionState
			res, err := cloudthinker.WaitForExecution(
				context.Background(),
				cloudthinker.ExecutionWaitConfig{
					InitialInterval: time.Millisecond,
					Timeout:         time.Second,
				},
				func(_ context.Context, _ string) (cloudthinker.ExecutionPollResult[int], error) {
					return cloudthinker.ExecutionPollResult[int]{
						State:      tc.raw,
						NextCursor: "5",
						Payload:    1,
					}, nil
				},
				func(update cloudthinker.ExecutionPollUpdate[int]) {
					seenUpdates = append(seenUpdates, update.State)
				},
			)
			if err != nil {
				t.Fatalf("WaitForExecution failed: %v", err)
			}
			if res.StopReason != cloudthinker.ExecutionStopTerminal {
				t.Fatalf("StopReason = %q, want %q", res.StopReason, cloudthinker.ExecutionStopTerminal)
			}
			if res.TerminalState != tc.want {
				t.Fatalf("TerminalState = %q, want %q", res.TerminalState, tc.want)
			}
			if res.FinalUpdate == nil || res.FinalUpdate.State != tc.want {
				t.Fatalf("FinalUpdate = %+v, want State %q", res.FinalUpdate, tc.want)
			}
			if len(seenUpdates) != 1 || seenUpdates[0] != tc.want {
				t.Fatalf("onUpdate states = %v, want [%q]", seenUpdates, tc.want)
			}
		})
	}
}
