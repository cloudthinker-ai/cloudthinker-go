package cloudthinker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Meta carries response metadata parsed from CloudThinker HTTP headers.
type Meta struct {
	StatusCode         int
	RequestID          string
	ETag               string
	Deprecation        string
	Sunset             string
	RateLimitLimit     *uint64
	RateLimitRemaining *uint64
	RateLimitReset     *uint64
	Headers            http.Header
}

// metaFromResponse extracts structured response metadata from an HTTP status
// code and header map.
func metaFromResponse(status int, headers http.Header) Meta {
	var cloned http.Header
	if headers != nil {
		cloned = headers.Clone()
	}
	return Meta{
		StatusCode:         status,
		RequestID:          headers.Get("X-Request-ID"),
		ETag:               headers.Get("ETag"),
		Deprecation:        headers.Get("Deprecation"),
		Sunset:             headers.Get("Sunset"),
		RateLimitLimit:     parseHeaderUint64(headers, "RateLimit-Limit"),
		RateLimitRemaining: parseHeaderUint64(headers, "RateLimit-Remaining"),
		RateLimitReset:     parseHeaderUint64(headers, "RateLimit-Reset"),
		Headers:            cloned,
	}
}

func parseHeaderUint64(headers http.Header, name string) *uint64 {
	raw := strings.TrimSpace(headers.Get(name))
	if raw == "" {
		return nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return nil
		}
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return nil
	}
	return &val
}

// Response pairs a decoded API payload with its HTTP response metadata.
type Response[T any] struct {
	Data T
	Meta Meta
}

// JSON wraps a typed value so it satisfies json.Marshaler without resorting to
// an untyped any request-body parameter.
type JSON[T any] struct {
	Value T
}

// MarshalJSON marshals the wrapped value using encoding/json.
func (j JSON[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(j.Value)
}

// BodyOf wraps a typed Go struct or value into a json.Marshaler suitable for
// write operations.
func BodyOf[T any](value T) JSON[T] {
	return JSON[T]{Value: value}
}

// Ptr returns a pointer to v. Useful when populating optional query struct
// fields such as Limit or Since.
func Ptr[T any](v T) *T {
	return &v
}

// Decode unmarshals a json.RawMessage into a typed value T.
func Decode[T any](raw json.RawMessage) (T, error) {
	var zero T
	if len(bytes.TrimSpace(raw)) == 0 {
		return zero, nil
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, &DecodeError{
			Message: fmt.Sprintf("failed to decode API response: %v", err),
			Err:     err,
		}
	}
	return out, nil
}

// DecodeResponse decodes a raw API response into a strongly typed Response[T]
// while preserving its Meta headers and status code.
func DecodeResponse[T any](resp *Response[json.RawMessage]) (*Response[T], error) {
	if resp == nil {
		return nil, &ConfigError{Message: "response must not be nil."}
	}
	if resp.Meta.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(resp.Data)) == 0 {
		var zero T
		return &Response[T]{
			Data: zero,
			Meta: resp.Meta,
		}, nil
	}
	var out T
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		return nil, &DecodeError{
			Message:    fmt.Sprintf("failed to decode API response: %v", err),
			StatusCode: resp.Meta.StatusCode,
			RequestID:  resp.Meta.RequestID,
			Err:        err,
		}
	}
	return &Response[T]{
		Data: out,
		Meta: resp.Meta,
	}, nil
}
