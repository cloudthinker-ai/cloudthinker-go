// Package cloudthinker provides the official Go client for the CloudThinker
// public API.
//
// It implements the shared CloudThinker SDK contract using only the Go standard
// library:
//   - Immutable, goroutine-safe Client with functional options
//   - Static bearer tokens and single-flight OAuth token refresh
//   - HTTPS-only base URL validation (loopback HTTP allowed for local development)
//   - Redirect refusal so credentials never leak cross-origin
//   - Stable UUID v4 Idempotency-Key across retries and NoAutoRetryOnUnknownOutcome
//   - Multi-client SurfaceProfile seam and optional ConfirmHandler hook
//   - Cursor pagination via both modern Go 1.23+ iter.Seq2 and classic Pager
//   - Cursor-streaming execution polling via WaitForExecution
package cloudthinker
