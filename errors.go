package cloudthinker

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Category is an open enum of CloudThinker API error categories.
// Unrecognized category values returned by newer API versions are preserved as
// their wire string so older SDK clients keep working.
type Category string

const (
	CategoryInvalidInput          Category = "invalid_input"
	CategoryUnauthenticated       Category = "unauthenticated"
	CategoryForbidden             Category = "forbidden"
	CategoryPolicyBlocked         Category = "policy_blocked"
	CategoryPlanLimit             Category = "plan_limit"
	CategoryNotFound              Category = "not_found"
	CategoryConflict              Category = "conflict"
	CategoryReconnectRequired     Category = "reconnect_required"
	CategoryRateLimited           Category = "rate_limited"
	CategoryDependencyUnavailable Category = "dependency_unavailable"
	CategoryDependencyTimeout     Category = "dependency_timeout"
	CategoryInternal              Category = "internal"
)

// String returns the canonical wire string of the category.
func (c Category) String() string {
	return string(c)
}

// IsKnown reports whether c matches one of the documented API error categories.
func (c Category) IsKnown() bool {
	switch c {
	case CategoryInvalidInput,
		CategoryUnauthenticated,
		CategoryForbidden,
		CategoryPolicyBlocked,
		CategoryPlanLimit,
		CategoryNotFound,
		CategoryConflict,
		CategoryReconnectRequired,
		CategoryRateLimited,
		CategoryDependencyUnavailable,
		CategoryDependencyTimeout,
		CategoryInternal:
		return true
	default:
		return false
	}
}

// CategoryForStatus maps an HTTP status code to its default error Category.
func CategoryForStatus(status int) Category {
	switch status {
	case http.StatusUnauthorized:
		return CategoryUnauthenticated
	case http.StatusForbidden:
		return CategoryForbidden
	case http.StatusNotFound:
		return CategoryNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		return CategoryConflict
	case http.StatusTooManyRequests:
		return CategoryRateLimited
	case http.StatusGatewayTimeout:
		return CategoryDependencyTimeout
	case http.StatusBadGateway, http.StatusServiceUnavailable:
		return CategoryDependencyUnavailable
	default:
		if status >= 500 && status <= 599 {
			return CategoryInternal
		}
		return CategoryInvalidInput
	}
}

// FieldPathSegment represents one element of a FieldError path, which on the
// wire may be either a string property name or an integer array index.
type FieldPathSegment struct {
	Key     string
	Index   int64
	IsIndex bool
}

// String formats the path segment as a key or decimal index.
func (s FieldPathSegment) String() string {
	if s.IsIndex {
		return strconv.FormatInt(s.Index, 10)
	}
	return s.Key
}

// UnmarshalJSON decodes a wire field path segment from either a JSON string or
// a JSON integer without using untyped any.
func (s *FieldPathSegment) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return fmt.Errorf("empty field path segment")
	}
	if trimmed[0] == '"' {
		var key string
		if err := json.Unmarshal(data, &key); err != nil {
			return fmt.Errorf("decode string field path segment: %w", err)
		}
		s.Key = key
		s.Index = 0
		s.IsIndex = false
		return nil
	}
	var idx int64
	if err := json.Unmarshal(data, &idx); err != nil {
		return fmt.Errorf("decode integer field path segment: %w", err)
	}
	s.Key = ""
	s.Index = idx
	s.IsIndex = true
	return nil
}

// MarshalJSON encodes the path segment back to a JSON string or integer.
func (s FieldPathSegment) MarshalJSON() ([]byte, error) {
	if s.IsIndex {
		return json.Marshal(s.Index)
	}
	return json.Marshal(s.Key)
}

// FieldError describes a single field-level validation error returned by the API.
type FieldError struct {
	Path    []FieldPathSegment `json:"path,omitempty"`
	Code    string             `json:"code"`
	Message string             `json:"message"`
}

// APIError is returned for non-2xx responses from the CloudThinker API.
type APIError struct {
	StatusCode   int
	Category     Category
	Code         string
	Message      string
	RequestID    string
	RetryAfter   time.Duration
	Action       string
	ActionTarget string
	Owner        string
	Recovery     string
	Outcome      string
	Retryable    bool
	Details      json.RawMessage
	Fields       []FieldError
	Headers      http.Header
}

// Error formats the API error message, appending the request ID when present.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil APIError>"
	}
	msg := e.Message
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if e.RequestID != "" {
		return fmt.Sprintf("%s (request %s)", msg, e.RequestID)
	}
	return msg
}

// HasUnknownOutcome reports whether the server indicated that the operation
// outcome is ambiguous ("unknown").
func (e *APIError) HasUnknownOutcome() bool {
	if e == nil {
		return false
	}
	return strings.EqualFold(e.Outcome, "unknown")
}

// ConfigError represents invalid client configuration or caller arguments
// detected before sending a network request.
type ConfigError struct {
	Message string
	Err     error
}

// Error returns the configuration error description.
func (e *ConfigError) Error() string {
	if e == nil {
		return "<nil ConfigError>"
	}
	return e.Message
}

// Unwrap returns the underlying error wrapped by this ConfigError, if any.
func (e *ConfigError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// NetworkError represents a transport, timeout, or context cancellation failure
// while communicating with CloudThinker.
type NetworkError struct {
	Message        string
	TimedOut       bool
	UnknownOutcome bool
	Err            error
}

// Error returns the transport error description.
func (e *NetworkError) Error() string {
	if e == nil {
		return "<nil NetworkError>"
	}
	return e.Message
}

// Unwrap returns the underlying transport error.
func (e *NetworkError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// DecodeError represents a failure to decode a response payload returned by the
// CloudThinker API.
type DecodeError struct {
	Message    string
	StatusCode int
	RequestID  string
	Err        error
}

// Error returns the decode error description.
func (e *DecodeError) Error() string {
	if e == nil {
		return "<nil DecodeError>"
	}
	if e.RequestID != "" {
		return fmt.Sprintf("%s (request %s)", e.Message, e.RequestID)
	}
	return e.Message
}

// Unwrap returns the underlying JSON decoding error.
func (e *DecodeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ConfirmationDeclinedError is returned when an interactive ConfirmHandler
// declines a write operation before it is sent to the API.
type ConfirmationDeclinedError struct {
	Operation string
	Method    string
	Path      string
}

// Error returns a concise message identifying the declined operation.
func (e *ConfirmationDeclinedError) Error() string {
	if e == nil {
		return "<nil ConfirmationDeclinedError>"
	}
	return fmt.Sprintf("operation declined by confirmation handler: %s", e.Operation)
}

// AsAPIError extracts an *APIError from err using errors.As.
func AsAPIError(err error) (*APIError, bool) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr, true
	}
	return nil, false
}

// IsBadRequest reports whether err is a 400 Bad Request APIError.
func IsBadRequest(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusBadRequest
}

// IsUnauthorized reports whether err is a 401 Unauthorized APIError.
func IsUnauthorized(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusUnauthorized
}

// IsForbidden reports whether err is a 403 Forbidden APIError.
func IsForbidden(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusForbidden
}

// IsNotFound reports whether err is a 404 Not Found APIError.
func IsNotFound(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusNotFound
}

// IsConflict reports whether err is a 409 Conflict APIError.
func IsConflict(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusConflict
}

// IsRateLimited reports whether err is a 429 Too Many Requests APIError.
func IsRateLimited(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode == http.StatusTooManyRequests
}

// IsInternalServerError reports whether err is a 5xx server APIError.
func IsInternalServerError(err error) bool {
	apiErr, ok := AsAPIError(err)
	return ok && apiErr.StatusCode >= http.StatusInternalServerError && apiErr.StatusCode <= 599
}

type wireErrorEnvelope struct {
	Error     *wireErrorDetail `json:"error"`
	RequestID string           `json:"request_id"`
}

type wireErrorDetail struct {
	Code         string          `json:"code"`
	Category     string          `json:"category"`
	Message      string          `json:"message"`
	Action       string          `json:"action"`
	ActionTarget string          `json:"action_target"`
	Owner        string          `json:"owner"`
	Recovery     string          `json:"recovery"`
	Outcome      string          `json:"outcome"`
	Retryable    *bool           `json:"retryable"`
	Details      json.RawMessage `json:"details"`
	FieldErrors  []FieldError    `json:"field_errors"`
}

type parsedErrorBody struct {
	err            *APIError
	payloadPresent bool
}

func parseErrorBody(
	status int,
	body []byte,
	headers http.Header,
	headerRequestID string,
	wait time.Duration,
) parsedErrorBody {
	var envelope wireErrorEnvelope
	payloadPresent := false
	if len(body) > 0 {
		if err := json.Unmarshal(body, &envelope); err == nil {
			payloadPresent = true
		}
	}

	var detail wireErrorDetail
	if envelope.Error != nil {
		detail = *envelope.Error
	}

	category := CategoryForStatus(status)
	if detail.Category != "" {
		category = Category(detail.Category)
	}
	code := detail.Code
	if code == "" {
		code = category.String()
	}
	message := detail.Message
	if message == "" {
		message = fmt.Sprintf("HTTP %d", status)
	}
	retryable := status == http.StatusTooManyRequests ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
	if detail.Retryable != nil {
		retryable = *detail.Retryable
	}
	requestID := headerRequestID
	if requestID == "" {
		requestID = envelope.RequestID
	}

	var clonedHeaders http.Header
	if headers != nil {
		clonedHeaders = headers.Clone()
	}

	var details json.RawMessage
	if len(detail.Details) > 0 {
		details = append(json.RawMessage(nil), detail.Details...)
	}

	return parsedErrorBody{
		err: &APIError{
			StatusCode:   status,
			Category:     category,
			Code:         code,
			Message:      message,
			RequestID:    requestID,
			RetryAfter:   wait,
			Action:       detail.Action,
			ActionTarget: detail.ActionTarget,
			Owner:        detail.Owner,
			Recovery:     detail.Recovery,
			Outcome:      detail.Outcome,
			Retryable:    retryable,
			Details:      details,
			Fields:       detail.FieldErrors,
			Headers:      clonedHeaders,
		},
		payloadPresent: payloadPresent,
	}
}

func refreshFailedError(status int, requestID string, headers http.Header) *APIError {
	var clonedHeaders http.Header
	if headers != nil {
		clonedHeaders = headers.Clone()
	}
	return &APIError{
		StatusCode: status,
		Category:   CategoryUnauthenticated,
		Code:       "refresh_failed",
		Message:    "The session expired. Sign in again to get new tokens.",
		RequestID:  requestID,
		Action:     "sign_in",
		Retryable:  false,
		Headers:    clonedHeaders,
	}
}
