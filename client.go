package cloudthinker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"
)

type clientConfig struct {
	token          string
	hasToken       bool
	oauth          OAuthConfig
	hasOAuth       bool
	baseURL        string
	workspace      string
	httpClient     *http.Client
	timeout        time.Duration
	hasTimeout     bool
	defaultHeaders http.Header
	surface        SurfaceProfile
	hasSurface     bool
	confirmHandler ConfirmHandler
	hasConfirm     bool
	retryPolicy    RetryPolicy
	retries        int
	hasRetries     bool
}

// Option configures a Client during construction via New or NewFromEnv.
type Option func(*clientConfig)

// WithToken configures static bearer authentication (ct_sat_, ct_wit_,
// ct_pat_, or ct_oat_).
func WithToken(token string) Option {
	return func(c *clientConfig) {
		c.token = token
		c.hasToken = true
	}
}

// WithOAuth configures OAuth authentication with single-flight token refresh.
func WithOAuth(cfg OAuthConfig) Option {
	return func(c *clientConfig) {
		c.oauth = cfg
		c.hasOAuth = true
	}
}

// WithBaseURL sets the CloudThinker API base URL (defaults to DefaultBaseURL).
func WithBaseURL(baseURL string) Option {
	return func(c *clientConfig) {
		c.baseURL = baseURL
	}
}

// WithWorkspace sets the default workspace ID for workspace-scoped endpoints.
func WithWorkspace(workspaceID string) Option {
	return func(c *clientConfig) {
		c.workspace = workspaceID
	}
}

// WithHTTPClient provides a custom *http.Client. The SDK copies the client
// struct shallowly and enforces CheckRedirect returning http.ErrUseLastResponse
// so credentials can never leak across redirects.
func WithHTTPClient(client *http.Client) Option {
	return func(c *clientConfig) {
		c.httpClient = client
	}
}

// WithTimeout sets the per-request HTTP timeout when no custom *http.Client is
// supplied (defaults to DefaultTimeout).
func WithTimeout(timeout time.Duration) Option {
	return func(c *clientConfig) {
		c.timeout = timeout
		c.hasTimeout = true
	}
}

// WithDefaultHeaders attaches additional HTTP headers to every SDK request.
// SDK-managed headers (Authorization, Accept, User-Agent,
// X-CloudThinker-Surface, Idempotency-Key, If-Match) always take precedence.
func WithDefaultHeaders(headers http.Header) Option {
	return func(c *clientConfig) {
		if headers != nil {
			c.defaultHeaders = headers.Clone()
		} else {
			c.defaultHeaders = nil
		}
	}
}

// WithSurface configures the multi-client SurfaceProfile (X-CloudThinker-Surface,
// User-Agent tag, and optional confirmation hook).
func WithSurface(profile SurfaceProfile) Option {
	return func(c *clientConfig) {
		c.surface = profile
		c.hasSurface = true
	}
}

// WithConfirmHandler installs an interactive ConfirmHandler invoked before
// write operations are sent over the network.
func WithConfirmHandler(handler ConfirmHandler) Option {
	return func(c *clientConfig) {
		c.confirmHandler = handler
		c.hasConfirm = true
	}
}

// WithRetryPolicy sets the default RetryPolicy used by requests that do not
// specify an explicit per-request override.
func WithRetryPolicy(policy RetryPolicy) Option {
	return func(c *clientConfig) {
		c.retryPolicy = policy
	}
}

// WithRetries sets the maximum number of retry attempts (defaults to DefaultRetries).
func WithRetries(retries int) Option {
	return func(c *clientConfig) {
		c.retries = retries
		c.hasRetries = true
	}
}

// CallOption configures per-request overrides on a derived Client handle via
// Client.WithOptions.
type CallOption func(*callConfig)

type callConfig struct {
	timeout     time.Duration
	hasTimeout  bool
	retryPolicy RetryPolicy
	hasPolicy   bool
}

// WithCallTimeout sets an explicit per-request HTTP timeout override on a
// derived Client handle.
func WithCallTimeout(timeout time.Duration) CallOption {
	return func(c *callConfig) {
		c.timeout = timeout
		c.hasTimeout = true
	}
}

// WithCallRetryPolicy sets an explicit per-request RetryPolicy override on a
// derived Client handle.
func WithCallRetryPolicy(policy RetryPolicy) CallOption {
	return func(c *callConfig) {
		c.retryPolicy = policy
		c.hasPolicy = true
	}
}

// Client is an immutable, goroutine-safe client for the CloudThinker public API.
//
// Scoped handles returned by Workspace and WithOptions share the underlying
// HTTP connection pool and single-flight OAuth refresh state.
type Client struct {
	transport       *transport
	workspace       string
	callTimeout     time.Duration
	callRetryPolicy RetryPolicy
}

// New constructs a validated CloudThinker Client from functional options.
func New(opts ...Option) (*Client, error) {
	var cfg clientConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.hasToken && cfg.hasOAuth {
		return nil, &ConfigError{Message: "Pass token or oauth, not both."}
	}
	rawURL := cfg.baseURL
	if strings.TrimSpace(rawURL) == "" {
		rawURL = DefaultBaseURL
	}
	baseURL, err := ValidateBaseURL(rawURL)
	if err != nil {
		return nil, err
	}

	var auth tokenProvider
	switch {
	case cfg.hasOAuth:
		provider, err := newOAuthProvider(cfg.oauth, baseURL)
		if err != nil {
			return nil, err
		}
		auth = provider
	case cfg.hasToken:
		provider, err := newStaticTokenProvider(cfg.token)
		if err != nil {
			return nil, err
		}
		auth = provider
	default:
		return nil, &ConfigError{Message: "Set token, oauth or CLOUDTHINKER_TOKEN."}
	}

	workspace := ""
	if cfg.workspace != "" {
		validated, err := validatePathSegment("workspace", cfg.workspace)
		if err != nil {
			return nil, err
		}
		workspace = validated
	}

	surfaceProfile := NewSurfaceProfile(SurfaceAPI)
	if cfg.hasSurface {
		surfaceProfile = cfg.surface
	}
	if cfg.hasConfirm {
		surfaceProfile.Confirm = cfg.confirmHandler
	}
	normalizedSurface, err := surfaceProfile.normalized()
	if err != nil {
		return nil, err
	}

	timeout := DefaultTimeout
	if cfg.hasTimeout {
		if cfg.timeout < 0 {
			return nil, &ConfigError{Message: "timeout must not be negative."}
		}
		timeout = cfg.timeout
	}

	retries := DefaultRetries
	if cfg.hasRetries {
		if cfg.retries < 0 {
			return nil, &ConfigError{Message: "retries must not be negative."}
		}
		retries = cfg.retries
	}

	retryPolicy, err := cfg.retryPolicy.normalized(RetryStandard)
	if err != nil {
		return nil, err
	}

	tr, err := newTransport(
		baseURL,
		auth,
		normalizedSurface,
		cfg.httpClient,
		timeout,
		cfg.hasTimeout,
		cfg.defaultHeaders,
		retries,
		retryPolicy,
	)
	if err != nil {
		return nil, err
	}

	return &Client{
		transport: tr,
		workspace: workspace,
	}, nil
}

// NewFromEnv constructs a Client from CLOUDTHINKER_TOKEN, CLOUDTHINKER_URL,
// and CLOUDTHINKER_WORKSPACE, applying any explicit opts with higher precedence.
// If the caller passes WithOAuth (or WithToken), CLOUDTHINKER_TOKEN is ignored.
func NewFromEnv(opts ...Option) (*Client, error) {
	var explicit clientConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&explicit)
		}
	}
	envOpts := make([]Option, 0, 3+len(opts))
	if !explicit.hasToken && !explicit.hasOAuth {
		if token := strings.TrimSpace(os.Getenv("CLOUDTHINKER_TOKEN")); token != "" {
			envOpts = append(envOpts, WithToken(token))
		}
	}
	if strings.TrimSpace(explicit.baseURL) == "" {
		if rawURL := strings.TrimSpace(os.Getenv("CLOUDTHINKER_URL")); rawURL != "" {
			envOpts = append(envOpts, WithBaseURL(rawURL))
		}
	}
	if strings.TrimSpace(explicit.workspace) == "" {
		if ws := strings.TrimSpace(os.Getenv("CLOUDTHINKER_WORKSPACE")); ws != "" {
			envOpts = append(envOpts, WithWorkspace(ws))
		}
	}
	envOpts = append(envOpts, opts...)
	return New(envOpts...)
}

// Workspace returns a new Client handle scoped to the given workspace ID while
// sharing the underlying HTTP connection pool and single-flight OAuth state.
func (c *Client) Workspace(id string) (*Client, error) {
	if c == nil || c.transport == nil {
		return nil, &ConfigError{Message: "client must not be nil."}
	}
	validated, err := validatePathSegment("workspace", id)
	if err != nil {
		return nil, err
	}
	return &Client{
		transport:       c.transport,
		workspace:       validated,
		callTimeout:     c.callTimeout,
		callRetryPolicy: c.callRetryPolicy,
	}, nil
}

// WithOptions returns a lightweight derived Client handle carrying per-request
// CallOption overrides while sharing the underlying HTTP pool and OAuth state.
func (c *Client) WithOptions(opts ...CallOption) (*Client, error) {
	if c == nil || c.transport == nil {
		return nil, &ConfigError{Message: "client must not be nil."}
	}
	var cfg callConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	timeout := c.callTimeout
	if cfg.hasTimeout {
		if cfg.timeout < 0 {
			return nil, &ConfigError{Message: "timeout must not be negative."}
		}
		timeout = cfg.timeout
	}
	policy := c.callRetryPolicy
	if cfg.hasPolicy {
		if cfg.retryPolicy != "" {
			normalized, err := cfg.retryPolicy.normalized(RetryStandard)
			if err != nil {
				return nil, err
			}
			policy = normalized
		} else {
			policy = ""
		}
	}
	return &Client{
		transport:       c.transport,
		workspace:       c.workspace,
		callTimeout:     timeout,
		callRetryPolicy: policy,
	}, nil
}

// WorkspaceID returns the configured default workspace ID, or "" if unset.
func (c *Client) WorkspaceID() string {
	if c == nil {
		return ""
	}
	return c.workspace
}

// BaseURL returns the validated API base URL string.
func (c *Client) BaseURL() string {
	if c == nil || c.transport == nil {
		return ""
	}
	return c.transport.baseURL.String()
}

// Surface returns the configured SurfaceProfile.
func (c *Client) Surface() SurfaceProfile {
	if c == nil || c.transport == nil {
		return NewSurfaceProfile(SurfaceAPI)
	}
	return c.transport.surface
}

// Close releases idle HTTP connections when the Client owns its *http.Client.
// If a custom *http.Client was provided via WithHTTPClient, Close is a no-op.
func (c *Client) Close() error {
	if c != nil && c.transport != nil {
		c.transport.close()
	}
	return nil
}

// String returns a redacted representation of Client so bearer or OAuth tokens
// never leak in fmt output or logs.
func (c *Client) String() string {
	if c == nil || c.transport == nil {
		return "Client{<nil>}"
	}
	return fmt.Sprintf(
		"Client{BaseURL:%q, Workspace:%q, Surface:%q, Auth:[redacted]}",
		c.transport.baseURL.String(),
		c.workspace,
		c.transport.surface.Surface.String(),
	)
}

// GoString returns a redacted Go-syntax representation of Client.
func (c *Client) GoString() string {
	return c.String()
}

// LogValue implements slog.LogValuer with redacted authentication details so
// structured logging never leaks secrets.
func (c *Client) LogValue() slog.Value {
	if c == nil || c.transport == nil {
		return slog.StringValue("Client{<nil>}")
	}
	return slog.GroupValue(
		slog.String("base_url", c.transport.baseURL.String()),
		slog.String("workspace", c.workspace),
		slog.String("surface", c.transport.surface.Surface.String()),
		slog.String("auth", "[redacted]"),
	)
}

// OperationCall describes an operation invocation used by generated wrappers.
type OperationCall struct {
	OperationID        string
	Method             string
	PathTemplate       string
	PathParams         []PathParam
	Query              []QueryParam
	Confirm            bool
	DefaultRetryPolicy RetryPolicy
}

const (
	defaultConnectionExecTimeoutSecs = 120.0
	connectionTimeoutGraceSecs       = 30.0
	connectionResumeTimeoutFloor     = 150 * time.Second
)

type connectionTimeoutBody struct {
	Timeout         *float64 `json:"timeout"`
	RunInBackground *bool    `json:"run_in_background"`
}

func connectionTimeoutFloor(operationID string, bodyBytes []byte) time.Duration {
	switch operationID {
	case "connections.writes.resume":
		return connectionResumeTimeoutFloor
	case "connections.reads.create", "connections.writes.create":
		if len(bodyBytes) > 0 {
			var parsed connectionTimeoutBody
			if err := json.Unmarshal(bodyBytes, &parsed); err == nil {
				if parsed.RunInBackground != nil && *parsed.RunInBackground {
					return 0
				}
				if parsed.Timeout != nil && !math.IsNaN(*parsed.Timeout) && !math.IsInf(*parsed.Timeout, 0) && *parsed.Timeout > 0 {
					return time.Duration((*parsed.Timeout + connectionTimeoutGraceSecs) * float64(time.Second))
				}
			}
		}
		return time.Duration((defaultConnectionExecTimeoutSecs + connectionTimeoutGraceSecs) * float64(time.Second))
	default:
		return 0
	}
}

func isNilMarshaler(body json.Marshaler) bool {
	if body == nil {
		return true
	}
	v := reflect.ValueOf(body)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Interface, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// RawRequest executes a spec-driven request against the configured base URL and
// returns the raw JSON payload paired with response metadata.
func (c *Client) RawRequest(
	ctx context.Context,
	method string,
	pathTemplate string,
	pathParams []PathParam,
	query []QueryParam,
	body json.Marshaler,
	opts *WriteOptions,
) (*Response[json.RawMessage], error) {
	return c.callOperation(
		ctx,
		OperationCall{
			OperationID:  fmt.Sprintf("%s %s", method, pathTemplate),
			Method:       method,
			PathTemplate: pathTemplate,
			PathParams:   pathParams,
			Query:        query,
		},
		body,
		opts,
	)
}

// RawPage executes a spec-driven cursor-paginated request and returns the first
// Page of raw JSON items.
func (c *Client) RawPage(
	ctx context.Context,
	method string,
	pathTemplate string,
	pathParams []PathParam,
	query []QueryParam,
	opts *RequestOptions,
) (*Page[json.RawMessage], error) {
	if c == nil || c.transport == nil {
		return nil, &ConfigError{Message: "client must not be nil."}
	}
	if ctx == nil {
		return nil, &ConfigError{Message: "context must not be nil."}
	}
	renderedPath, err := c.renderScopedPath(pathTemplate, pathParams)
	if err != nil {
		return nil, err
	}
	targetURL, err := c.transport.buildURL(renderedPath, query)
	if err != nil {
		return nil, err
	}
	policy := c.callRetryPolicy
	timeout := c.callTimeout
	if opts != nil {
		if opts.RetryPolicy != "" {
			policy = opts.RetryPolicy
		}
		if opts.Timeout != 0 {
			timeout = opts.Timeout
		}
	}
	effectivePolicy, err := policy.normalized(c.transport.retryPolicy)
	if err != nil {
		return nil, err
	}
	raw, err := c.transport.send(ctx, method, targetURL, nil, sendOptions{
		policy:  effectivePolicy,
		timeout: timeout,
	})
	if err != nil {
		return nil, err
	}
	return decodePage[json.RawMessage](
		raw.bytes,
		raw.meta,
		&pageContinuation{
			transport:   c.transport,
			method:      method,
			path:        renderedPath,
			baseQuery:   cloneQueryParams(query),
			retryPolicy: effectivePolicy,
			timeout:     timeout,
		},
	)
}

// Fetch executes a request and decodes the response payload directly into T.
func Fetch[T any](
	ctx context.Context,
	c *Client,
	method string,
	pathTemplate string,
	pathParams []PathParam,
	query []QueryParam,
	body json.Marshaler,
	opts *WriteOptions,
) (*Response[T], error) {
	rawResp, err := c.RawRequest(ctx, method, pathTemplate, pathParams, query, body, opts)
	if err != nil {
		return nil, err
	}
	return DecodeResponse[T](rawResp)
}

// FetchPage executes a cursor-paginated request and returns a strongly typed
// first Page[T] supporting both modern iter.Seq2 and classic Pager iteration.
func FetchPage[T any](
	ctx context.Context,
	c *Client,
	method string,
	pathTemplate string,
	pathParams []PathParam,
	query []QueryParam,
	opts *RequestOptions,
) (*Page[T], error) {
	rawPage, err := c.RawPage(ctx, method, pathTemplate, pathParams, query, opts)
	if err != nil {
		return nil, err
	}
	return TypedPage[T](rawPage)
}

func (c *Client) callOperation(
	ctx context.Context,
	call OperationCall,
	body json.Marshaler,
	opts *WriteOptions,
) (*Response[json.RawMessage], error) {
	if c == nil || c.transport == nil {
		return nil, &ConfigError{Message: "client must not be nil."}
	}
	if ctx == nil {
		return nil, &ConfigError{Message: "context must not be nil."}
	}

	renderedPath, err := c.renderScopedPath(call.PathTemplate, call.PathParams)
	if err != nil {
		return nil, err
	}

	if c.transport.surface.HasConfirmHandler() && (call.Confirm || isWriteMethod(call.Method)) {
		var target, summary string
		if opts != nil {
			target = opts.ConfirmTarget
			summary = opts.ConfirmSummary
		}
		if err := c.runConfirm(ctx, call.OperationID, call.Method, renderedPath, target, summary); err != nil {
			return nil, err
		}
	}

	var bodyBytes []byte
	if !isNilMarshaler(body) {
		encoded, err := body.MarshalJSON()
		if err != nil {
			return nil, &ConfigError{
				Message: fmt.Sprintf("failed to serialize request body: %v", err),
				Err:     err,
			}
		}
		bodyBytes = encoded
	}

	targetURL, err := c.transport.buildURL(renderedPath, call.Query)
	if err != nil {
		return nil, err
	}

	var key, etag string
	policy := call.DefaultRetryPolicy
	if c.callRetryPolicy != "" {
		policy = c.callRetryPolicy
	}
	timeout := c.callTimeout
	if opts != nil {
		key = opts.Key
		etag = opts.ETag
		if opts.RetryPolicy != "" {
			policy = opts.RetryPolicy
		}
		if opts.Timeout != 0 {
			timeout = opts.Timeout
		}
	}
	var timeoutFloor time.Duration
	if timeout == 0 {
		timeoutFloor = connectionTimeoutFloor(call.OperationID, bodyBytes)
	}

	raw, err := c.transport.send(ctx, call.Method, targetURL, bodyBytes, sendOptions{
		idempotencyKey: key,
		etag:           etag,
		policy:         policy,
		timeout:        timeout,
		timeoutFloor:   timeoutFloor,
	})
	if err != nil {
		return nil, err
	}

	if raw.meta.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(raw.bytes)) == 0 {
		return &Response[json.RawMessage]{
			Data: nil,
			Meta: raw.meta,
		}, nil
	}
	if !json.Valid(raw.bytes) {
		var syntaxCheck json.RawMessage
		unmarshalErr := json.Unmarshal(raw.bytes, &syntaxCheck)
		return nil, &DecodeError{
			Message:    fmt.Sprintf("failed to decode API response: %v", unmarshalErr),
			StatusCode: raw.meta.StatusCode,
			RequestID:  raw.meta.RequestID,
			Err:        unmarshalErr,
		}
	}
	return &Response[json.RawMessage]{
		Data: json.RawMessage(raw.bytes),
		Meta: raw.meta,
	}, nil
}

func (c *Client) renderScopedPath(pathTemplate string, pathParams []PathParam) (string, error) {
	params := make([]PathParam, 0, len(pathParams)+1)
	if strings.Contains(pathTemplate, "{workspace_id}") {
		if c.workspace == "" {
			return "", &ConfigError{
				Message: "No workspace: pass WithWorkspace, set CLOUDTHINKER_WORKSPACE or call client.Workspace(id).",
			}
		}
		params = append(params, PathParam{Name: "workspace_id", Value: c.workspace})
	}
	params = append(params, pathParams...)
	return renderPathTemplate(pathTemplate, params)
}

func (c *Client) runConfirm(
	ctx context.Context,
	operation string,
	method string,
	path string,
	target string,
	summary string,
) error {
	decision, err := c.transport.surface.Confirm.Confirm(ctx, ConfirmRequest{
		Surface:   c.transport.surface.Surface,
		Operation: operation,
		Method:    method,
		Path:      path,
		Target:    target,
		Summary:   summary,
	})
	if err != nil {
		return fmt.Errorf("confirm operation %s: %w", operation, err)
	}
	if decision != ConfirmAllow {
		return &ConfirmationDeclinedError{
			Operation: operation,
			Method:    method,
			Path:      path,
		}
	}
	return nil
}

func cloneQueryParams(in []QueryParam) []QueryParam {
	if len(in) == 0 {
		return nil
	}
	out := make([]QueryParam, len(in))
	copy(out, in)
	return out
}
