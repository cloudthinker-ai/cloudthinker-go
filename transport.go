package cloudthinker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	// SDKVersion is the semantic version reported in the User-Agent header.
	SDKVersion = "0.1.0"
	// DefaultBaseURL is the production CloudThinker public API base URL.
	DefaultBaseURL = "https://app.cloudthinker.io/api/public"
	// DefaultTimeout is the per-request HTTP timeout when no custom client is provided.
	DefaultTimeout = 60 * time.Second
	// DefaultRetries is the default maximum number of retry attempts.
	DefaultRetries = 2

	baseBackoff      = 500 * time.Millisecond
	maxBackoff       = 8 * time.Second
	maxRetryWait     = 60 * time.Second
	headerIdemKey    = "Idempotency-Key"
	headerIfMatch    = "If-Match"
	headerRequestID  = "X-Request-ID"
	headerRetryAfter = "Retry-After"
	headerRateReset  = "RateLimit-Reset"
)

// RetryPolicy controls retry behavior when a request encounters a transport or
// server error.
type RetryPolicy string

const (
	// RetryStandard retries 429s, server-marked retryable errors, and transient
	// transport failures with bounded jittered exponential backoff.
	RetryStandard RetryPolicy = "standard"
	// RetryNoAutoRetryOnUnknownOutcome never automatically retries after a
	// network error, timeout, or ambiguous server error (outcome == "unknown" or
	// 5xx) where a write may already have executed. Only explicit pre-execution
	// rejections (401 auth refresh, 429 rate limit) may retry.
	RetryNoAutoRetryOnUnknownOutcome RetryPolicy = "no_auto_retry_on_unknown_outcome"
)

func (p RetryPolicy) normalized(fallback RetryPolicy) (RetryPolicy, error) {
	effective := p
	if effective == "" {
		effective = fallback
	}
	if effective == "" {
		effective = RetryStandard
	}
	switch effective {
	case RetryStandard, RetryNoAutoRetryOnUnknownOutcome:
		return effective, nil
	default:
		return "", &ConfigError{Message: fmt.Sprintf("unknown retry policy: %q", string(effective))}
	}
}

// PathParam is a named parameter substituted into an API path template.
type PathParam struct {
	Name  string
	Value string
}

// QueryParam is an ordered query key/value pair appended to an API request URL.
type QueryParam struct {
	Name  string
	Value string
}

// RequestOptions holds optional per-request settings for read operations.
type RequestOptions struct {
	RetryPolicy RetryPolicy
	// Timeout overrides the client default timeout for this request.
	Timeout time.Duration
}

// WithTimeout returns a copy of RequestOptions with the given per-request timeout.
func (o *RequestOptions) WithTimeout(timeout time.Duration) *RequestOptions {
	var out RequestOptions
	if o != nil {
		out = *o
	}
	out.Timeout = timeout
	return &out
}

// WriteOptions holds per-request controls for write operations (POST, PATCH,
// PUT, DELETE).
type WriteOptions struct {
	// Key is the caller-supplied Idempotency-Key. When empty, a random UUID v4
	// is generated and reused identically across retries.
	Key string
	// ETag is sent in the If-Match header for optimistic concurrency control.
	ETag string
	// RetryPolicy overrides the operation and client default retry policy for this request.
	RetryPolicy RetryPolicy
	// Timeout overrides the client default timeout for this request.
	Timeout time.Duration
	// ConfirmTarget is an optional target label forwarded to ConfirmHandler.
	ConfirmTarget string
	// ConfirmSummary is an optional summary forwarded to ConfirmHandler.
	ConfirmSummary string
}

// WithTimeout returns a copy of WriteOptions with the given per-request timeout.
func (o *WriteOptions) WithTimeout(timeout time.Duration) *WriteOptions {
	var out WriteOptions
	if o != nil {
		out = *o
	}
	out.Timeout = timeout
	return &out
}

// NoAutoRetryOnUnknownOutcome returns WriteOptions configured with
// RetryNoAutoRetryOnUnknownOutcome for direct write dispatch/resume calls.
func NoAutoRetryOnUnknownOutcome() *WriteOptions {
	return &WriteOptions{
		RetryPolicy: RetryNoAutoRetryOnUnknownOutcome,
	}
}

type sendOptions struct {
	idempotencyKey string
	etag           string
	policy         RetryPolicy
	timeout        time.Duration
	timeoutFloor   time.Duration
}

type rawResponse struct {
	bytes []byte
	meta  Meta
}

type transport struct {
	httpClient        *http.Client
	ownsHTTPClient    bool
	baseURL           *url.URL
	basePrefix        string
	auth              tokenProvider
	surface           SurfaceProfile
	defaultHeaders    http.Header
	retries           int
	retryPolicy       RetryPolicy
	timeout           time.Duration
	hasDefaultTimeout bool
	explicitTimeout   bool
}

func refuseRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func newTransport(
	baseURL *url.URL,
	auth tokenProvider,
	surface SurfaceProfile,
	customHTTP *http.Client,
	timeout time.Duration,
	explicitTimeout bool,
	defaultHeaders http.Header,
	retries int,
	retryPolicy RetryPolicy,
) (*transport, error) {
	var httpClient *http.Client
	ownsHTTPClient := false
	hasDefaultTimeout := false
	hasExplicitTimeout := false
	if customHTTP != nil {
		cloned := *customHTTP
		cloned.CheckRedirect = refuseRedirects
		httpClient = &cloned
	} else {
		// Leave http.Client.Timeout = 0 so per-attempt timeouts are enforced via
		// context.WithTimeout without silently truncating longer caller ctx deadlines.
		httpClient = &http.Client{
			Timeout:       0,
			CheckRedirect: refuseRedirects,
		}
		ownsHTTPClient = true
		hasDefaultTimeout = timeout > 0
		hasExplicitTimeout = explicitTimeout && timeout > 0
	}

	var clonedHeaders http.Header
	if defaultHeaders != nil {
		clonedHeaders = defaultHeaders.Clone()
	}

	return &transport{
		httpClient:        httpClient,
		ownsHTTPClient:    ownsHTTPClient,
		baseURL:           baseURL,
		basePrefix:        normalizeBasePrefix(baseURL),
		auth:              auth,
		surface:           surface,
		defaultHeaders:    clonedHeaders,
		retries:           retries,
		retryPolicy:       retryPolicy,
		timeout:           timeout,
		hasDefaultTimeout: hasDefaultTimeout,
		explicitTimeout:   hasExplicitTimeout,
	}, nil
}

func (t *transport) close() {
	if t.ownsHTTPClient && t.httpClient != nil {
		t.httpClient.CloseIdleConnections()
	}
}

func decodeAndValidateRelPath(relPath string) (string, error) {
	parts := strings.Split(relPath, "/")
	decoded := make([]string, len(parts))
	for i, seg := range parts {
		if seg == "." || seg == ".." {
			return "", &ConfigError{
				Message: "Refusing to send credentials outside the configured API base URL.",
			}
		}
		unescaped, err := url.PathUnescape(seg)
		if err != nil {
			return "", &ConfigError{
				Message: fmt.Sprintf("invalid percent-encoding in request path %q: %v", relPath, err),
			}
		}
		if unescaped == "." || unescaped == ".." || strings.ContainsAny(unescaped, "/\\") {
			return "", &ConfigError{
				Message: "Refusing to send credentials outside the configured API base URL.",
			}
		}
		decoded[i] = unescaped
	}
	return strings.Join(decoded, "/"), nil
}

func (t *transport) buildURL(relPath string, query []QueryParam) (*url.URL, error) {
	if !strings.HasPrefix(relPath, "/") {
		return nil, &ConfigError{
			Message: fmt.Sprintf("request path must start with '/': %s", relPath),
		}
	}
	decodedRelPath, err := decodeAndValidateRelPath(relPath)
	if err != nil {
		return nil, err
	}
	basePath := strings.TrimRight(t.baseURL.Path, "/")
	u := *t.baseURL
	u.Path = basePath + decodedRelPath
	u.RawPath = ""
	if len(query) > 0 {
		var b strings.Builder
		for i, pair := range query {
			if i > 0 {
				b.WriteByte('&')
			}
			b.WriteString(url.QueryEscape(pair.Name))
			b.WriteByte('=')
			b.WriteString(url.QueryEscape(pair.Value))
		}
		u.RawQuery = b.String()
	}
	if err := t.ensureSameBase(&u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (t *transport) ensureSameBase(target *url.URL) error {
	if target == nil {
		return &ConfigError{Message: "Refusing to send credentials outside the configured API base URL."}
	}
	sameOrigin := target.Scheme == t.baseURL.Scheme &&
		strings.EqualFold(target.Hostname(), t.baseURL.Hostname()) &&
		effectivePort(target) == effectivePort(t.baseURL)
	cleaned := *target
	cleaned.Path = path.Clean("/" + target.Path)
	if strings.HasSuffix(target.Path, "/") && cleaned.Path != "/" {
		cleaned.Path += "/"
	}
	cleaned.RawPath = ""
	targetStr := cleaned.String()
	trimmedPrefix := strings.TrimRight(t.basePrefix, "/")
	allowed := sameOrigin && (strings.HasPrefix(targetStr, t.basePrefix) || targetStr == trimmedPrefix)
	if !allowed {
		return &ConfigError{
			Message: "Refusing to send credentials outside the configured API base URL.",
		}
	}
	return nil
}

func (t *transport) effectiveTimeout(ctx context.Context, explicit, floor time.Duration) (time.Duration, error) {
	if explicit < 0 {
		return 0, &ConfigError{Message: "timeout must not be negative."}
	}
	if explicit > 0 {
		return explicit, nil
	}
	if !t.hasDefaultTimeout || t.timeout <= 0 {
		return 0, nil
	}
	if !t.explicitTimeout {
		if _, hasDeadline := ctx.Deadline(); hasDeadline {
			return 0, nil
		}
	}
	effective := t.timeout
	if floor > effective {
		effective = floor
	}
	return effective, nil
}

type attemptResult struct {
	status     int
	headers    http.Header
	body       []byte
	doErr      error
	readErr    error
	attemptErr error
}

func (t *transport) executeAttempt(
	ctx context.Context,
	attemptTimeout time.Duration,
	method string,
	targetURL string,
	baseHeaders http.Header,
	token string,
	body []byte,
) (attemptResult, error) {
	attemptCtx := ctx
	var cancel context.CancelFunc
	if attemptTimeout > 0 {
		attemptCtx, cancel = context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(attemptCtx, method, targetURL, bodyReader)
	if err != nil {
		return attemptResult{}, &ConfigError{
			Message: fmt.Sprintf("build HTTP request: %v", err),
			Err:     err,
		}
	}
	req.Header = baseHeaders.Clone()
	req.Header.Set("Authorization", "Bearer "+token)

	resp, doErr := t.httpClient.Do(req)
	if doErr != nil {
		return attemptResult{
			doErr:      doErr,
			attemptErr: attemptCtx.Err(),
		}, nil
	}

	status := resp.StatusCode
	respHeaders := resp.Header.Clone()
	respBytes, readErr := readAndCloseBody(resp.Body)
	if readErr != nil {
		return attemptResult{
			status:     status,
			headers:    respHeaders,
			readErr:    readErr,
			attemptErr: attemptCtx.Err(),
		}, nil
	}

	return attemptResult{
		status:  status,
		headers: respHeaders,
		body:    respBytes,
	}, nil
}

func (t *transport) authContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

func (t *transport) send(
	ctx context.Context,
	method string,
	targetURL *url.URL,
	body []byte,
	opts sendOptions,
) (rawResponse, error) {
	if err := t.ensureSameBase(targetURL); err != nil {
		return rawResponse{}, err
	}

	effectivePolicy, err := opts.policy.normalized(t.retryPolicy)
	if err != nil {
		return rawResponse{}, err
	}

	attemptTimeout, err := t.effectiveTimeout(ctx, opts.timeout, opts.timeoutFloor)
	if err != nil {
		return rawResponse{}, err
	}

	isWrite := isWriteMethod(method)
	effectiveKey := ""
	if isWrite {
		if opts.idempotencyKey != "" {
			if err := validateHeaderValue(headerIdemKey, opts.idempotencyKey); err != nil {
				return rawResponse{}, err
			}
			effectiveKey = opts.idempotencyKey
		} else {
			generated, err := newUUIDv4()
			if err != nil {
				return rawResponse{}, fmt.Errorf("generate idempotency key: %w", err)
			}
			effectiveKey = generated
		}
	}
	if opts.etag != "" {
		if err := validateHeaderValue(headerIfMatch, opts.etag); err != nil {
			return rawResponse{}, err
		}
	}

	baseHeaders := make(http.Header)
	for k, vals := range t.defaultHeaders {
		for _, v := range vals {
			baseHeaders.Add(k, v)
		}
	}
	baseHeaders.Set("Accept", "application/json")
	baseHeaders.Set("User-Agent", t.surface.UserAgent(SDKVersion))
	baseHeaders.Set(SurfaceHeader, t.surface.Surface.String())
	if len(body) > 0 {
		baseHeaders.Set("Content-Type", "application/json")
	}
	if effectiveKey != "" {
		baseHeaders.Set(headerIdemKey, effectiveKey)
	}
	if opts.etag != "" {
		baseHeaders.Set(headerIfMatch, opts.etag)
	}

	tokenCtx, cancelToken := t.authContext(ctx, attemptTimeout)
	token, generation, err := t.auth.token(tokenCtx, t.httpClient)
	cancelToken()
	if err != nil {
		return rawResponse{}, err
	}

	refreshed := false
	attempt := 0

	for {
		res, buildErr := t.executeAttempt(ctx, attemptTimeout, method, targetURL.String(), baseHeaders, token, body)
		if buildErr != nil {
			return rawResponse{}, buildErr
		}
		if res.doErr != nil {
			timedOut := isTimeoutError(res.doErr) || errors.Is(res.attemptErr, context.DeadlineExceeded)
			unknownOutcome := isWrite
			if ctx.Err() != nil || (timedOut && isWrite) || effectivePolicy == RetryNoAutoRetryOnUnknownOutcome || attempt >= t.retries {
				return rawResponse{}, &NetworkError{
					Message:        fmt.Sprintf("Could not reach CloudThinker: %v", res.doErr),
					TimedOut:       timedOut,
					UnknownOutcome: unknownOutcome,
					Err:            res.doErr,
				}
			}
			if sleepErr := sleepWithContext(ctx, jitteredBackoff(attempt)); sleepErr != nil {
				return rawResponse{}, &NetworkError{
					Message:        fmt.Sprintf("Request cancelled while waiting to retry: %v", sleepErr),
					TimedOut:       errors.Is(sleepErr, context.DeadlineExceeded),
					UnknownOutcome: unknownOutcome,
					Err:            sleepErr,
				}
			}
			attempt++
			continue
		}

		if res.readErr != nil {
			timedOut := isTimeoutError(res.readErr) || errors.Is(res.attemptErr, context.DeadlineExceeded)
			if ctx.Err() != nil || (timedOut && isWrite) || effectivePolicy == RetryNoAutoRetryOnUnknownOutcome || attempt >= t.retries {
				return rawResponse{}, &NetworkError{
					Message:        fmt.Sprintf("Failed to read CloudThinker response: %v", res.readErr),
					TimedOut:       timedOut,
					UnknownOutcome: isWrite,
					Err:            res.readErr,
				}
			}
			if sleepErr := sleepWithContext(ctx, jitteredBackoff(attempt)); sleepErr != nil {
				return rawResponse{}, &NetworkError{
					Message:        fmt.Sprintf("Request cancelled while waiting to retry: %v", sleepErr),
					TimedOut:       errors.Is(sleepErr, context.DeadlineExceeded),
					UnknownOutcome: isWrite,
					Err:            sleepErr,
				}
			}
			attempt++
			continue
		}

		status := res.status
		respHeaders := res.headers
		respBytes := res.body
		meta := metaFromResponse(status, respHeaders)
		wait, hasWait := parseWaitDuration(respHeaders)

		if status == http.StatusUnauthorized && !refreshed {
			refreshed = true
			refreshCtx, cancelRefresh := t.authContext(ctx, attemptTimeout)
			nextToken, nextGen, supported, refreshErr := t.auth.refresh(refreshCtx, t.httpClient, token, generation)
			cancelRefresh()
			if refreshErr != nil {
				return rawResponse{}, refreshErr
			}
			if supported && nextToken != token {
				token = nextToken
				generation = nextGen
				continue
			}
		}

		if status >= 200 && status < 300 {
			return rawResponse{
				bytes: respBytes,
				meta:  meta,
			}, nil
		}

		parsed := parseErrorBody(status, respBytes, respHeaders, meta.RequestID, wait)
		delay, retry := shouldRetry(
			status,
			parsed.err,
			parsed.payloadPresent,
			effectivePolicy,
			attempt,
			t.retries,
			wait,
			hasWait,
		)
		if retry {
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return rawResponse{}, &NetworkError{
					Message:        fmt.Sprintf("Request cancelled while waiting to retry: %v", sleepErr),
					TimedOut:       errors.Is(sleepErr, context.DeadlineExceeded),
					UnknownOutcome: isWrite,
					Err:            sleepErr,
				}
			}
			attempt++
			continue
		}
		return rawResponse{}, parsed.err
	}
}

// ValidateBaseURL validates a CloudThinker API base URL according to the shared
// SDK contract: HTTPS is required except for loopback HTTP hosts (localhost,
// *.localhost, 127.0.0.1, [::1]); embedded credentials, queries, and fragments
// are rejected.
func ValidateBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, &ConfigError{
			Message: fmt.Sprintf("invalid url: %v", err),
			Err:     err,
		}
	}
	if u.Host == "" {
		return nil, &ConfigError{Message: "url must include a host."}
	}
	host := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
	isLocal := host == "localhost" ||
		host == "127.0.0.1" ||
		host == "::1" ||
		strings.HasSuffix(host, ".localhost")

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(isLocal && scheme == "http") {
		return nil, &ConfigError{Message: "url must use https."}
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, &ConfigError{
			Message: "url must not carry credentials, a query or a fragment.",
		}
	}
	return u, nil
}

func validatePathSegment(name, value string) (string, error) {
	if value == "" || value == "." || value == ".." || strings.ContainsAny(value, `/\`) {
		return "", &ConfigError{
			Message: fmt.Sprintf("Invalid value for path parameter %s.", name),
		}
	}
	return value, nil
}

func renderPathTemplate(template string, params []PathParam) (string, error) {
	rendered := template
	for _, p := range params {
		checked, err := validatePathSegment(p.Name, p.Value)
		if err != nil {
			return "", err
		}
		encoded := url.PathEscape(checked)
		rendered = strings.ReplaceAll(rendered, "{"+p.Name+"}", encoded)
	}
	if strings.ContainsAny(rendered, "{}") {
		return "", &ConfigError{
			Message: fmt.Sprintf("Missing path parameter in %s.", template),
		}
	}
	return rendered, nil
}

func validateHeaderValue(name, value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return &ConfigError{
			Message: fmt.Sprintf("invalid %s header: must not contain CR or LF", name),
		}
	}
	return nil
}

func parseWaitDuration(headers http.Header) (time.Duration, bool) {
	if d, ok := parseDeltaHeader(headers, headerRetryAfter); ok {
		return d, true
	}
	return parseDeltaHeader(headers, headerRateReset)
}

func parseDeltaHeader(headers http.Header, name string) (time.Duration, bool) {
	raw := strings.TrimSpace(headers.Get(name))
	if raw == "" {
		return 0, false
	}
	allDigits := true
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		secs, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return 0, false
		}
		maxSecs := uint64(maxRetryWait/time.Second) + 1
		if secs > maxSecs {
			return time.Duration(maxSecs) * time.Second, true
		}
		return time.Duration(secs) * time.Second, true
	}
	parsedTime, err := http.ParseTime(raw)
	if err != nil {
		return 0, false
	}
	remaining := time.Until(parsedTime)
	if remaining < 0 {
		remaining = 0
	}
	return remaining, true
}

func shouldRetry(
	status int,
	apiErr *APIError,
	payloadPresent bool,
	policy RetryPolicy,
	attempt int,
	maxRetries int,
	wait time.Duration,
	hasWait bool,
) (time.Duration, bool) {
	if attempt >= maxRetries || status < 400 {
		return 0, false
	}
	retryable := false
	switch policy {
	case RetryStandard:
		if payloadPresent {
			retryable = apiErr.Retryable
		} else {
			retryable = status == http.StatusTooManyRequests ||
				status == http.StatusBadGateway ||
				status == http.StatusServiceUnavailable ||
				status == http.StatusGatewayTimeout
		}
	case RetryNoAutoRetryOnUnknownOutcome:
		// Never retry ambiguous outcomes or 5xx errors where a write may have
		// already executed. Only explicit pre-execution 429s may retry.
		retryable = status == http.StatusTooManyRequests &&
			!apiErr.HasUnknownOutcome() &&
			(!payloadPresent || apiErr.Retryable)
	}
	if !retryable {
		return 0, false
	}
	if hasWait {
		if wait > maxRetryWait {
			return 0, false
		}
		return wait, true
	}
	return jitteredBackoff(attempt), true
}

func jitteredBackoff(attempt int) time.Duration {
	shift := attempt
	if shift < 0 {
		shift = 0
	}
	if shift > 10 {
		shift = 10
	}
	capDur := baseBackoff << uint(shift)
	if capDur > maxBackoff || capDur <= 0 {
		capDur = maxBackoff
	}
	capMs := uint64(capDur / time.Millisecond)
	if capMs == 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return capDur / 2
	}
	randomVal := binary.LittleEndian.Uint64(buf[:])
	return time.Duration(randomVal%capMs) * time.Millisecond
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func isWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func normalizeBasePrefix(baseURL *url.URL) string {
	raw := baseURL.String()
	if strings.HasSuffix(raw, "/") {
		return raw
	}
	return raw + "/"
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		b[0:4],
		b[4:6],
		b[6:8],
		b[8:10],
		b[10:16],
	), nil
}
