# Changelog

All notable changes to `github.com/cloudthinker-ai/cloudthinker-go` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this module adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Library: `library.items.list`, `library.items.get`, `library.items.create` and `library.items.update` list, search, read and save Library pages and files.

## [0.1.0] - 2026-12-21

### Added

- Initial official CloudThinker Go SDK (`github.com/cloudthinker-ai/cloudthinker-go`) built solely on the Go standard library (zero third-party runtime dependencies).
- Immutable, goroutine-safe `Client` with functional options (`WithToken`, `WithOAuth`, `WithBaseURL`, `WithWorkspace`, `WithHTTPClient`, `WithTimeout`, `WithDefaultHeaders`, `WithSurface`, `WithConfirmHandler`, `WithRetryPolicy`, `WithRetries`), `New`, `NewFromEnv`, `Workspace`, `RawRequest`, `RawPage`, `Fetch`, `FetchPage`, and `Close`.
- Secret redaction across `fmt` (`String`/`GoString`) and `log/slog` (`LogValue`) for `Client`, `Tokens`, and `OAuthConfig`.
- Single-flight OAuth token refresh with `sync.Mutex` + broadcast channel, `TokenStore` (`Load`/`Save`), same-origin endpoint validation, and safe `expires_in` bounds checking.
- Hardened HTTP transport enforcing HTTPS (with loopback HTTP exemption), redirect refusal (`http.ErrUseLastResponse`), stable UUID v4 `Idempotency-Key` across retries, `Retry-After`/`RateLimit-Reset` handling, jittered exponential backoff, and `RetryNoAutoRetryOnUnknownOutcome`.
- Multi-client `SurfaceProfile` seam covering all 7 surfaces (`api`, `cli`, `mcp`, `desktop`, `cicd`, `embed`, `mobile`) with sanitized `User-Agent` and optional `ConfirmHandler` / `ConfirmFunc`.
- Generic `Page[T]` and `Pager[T]` supporting both Go 1.23+ `iter.Seq2` (`All(ctx)`) and classic `Next(ctx)` / `Value()` / `Err()` iteration.
- Cursor-streaming execution poller (`WaitForExecution`) with safe backoff clamping, cancellation, timeout, and immediate exit on terminal and `awaiting_approval` states.
- Generated operation table (`Operations`, `OperationByID`), typed `*Query` structs, and module/resource accessors for all 79 public API v1 operations via `sdk/templates/render_go.py`.
