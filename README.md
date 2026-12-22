# CloudThinker Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/cloudthinker-ai/cloudthinker-go.svg)](https://pkg.go.dev/github.com/cloudthinker-ai/cloudthinker-go)

Official Go client for the CloudThinker public API (`public-v1.json`). Built with zero third-party runtime dependencies using only the Go standard library, matching the shared CloudThinker SDK contract across TypeScript, Python, Rust, and Go.

## Installation

```bash
go get github.com/cloudthinker-ai/cloudthinker-go@v0.1.0
```

On Windows PowerShell:

```powershell
go get github.com/cloudthinker-ai/cloudthinker-go@v0.1.0
```

## Requirements

- **Go 1.23 or newer** (uses `iter.Seq2` and `log/slog`; tested across Go 1.23–1.27).
- **Zero third-party runtime dependencies** — standard library only.

## Configuration

Supply credentials through your secret manager or environment:

| Variable | Description |
| --- | --- |
| `CLOUDTHINKER_TOKEN` | Static access token (`ct_sat_`, `ct_wit_`, `ct_pat_`, or `ct_oat_`). |
| `CLOUDTHINKER_URL` | HTTPS API base URL (default: `https://app.cloudthinker.io/api/public`). |
| `CLOUDTHINKER_WORKSPACE` | Default workspace ID for workspace-scoped operations. |

HTTPS is required for all non-loopback hosts. Plain HTTP is accepted only for `localhost`, `*.localhost`, `127.0.0.1`, and `[::1]`. Embedded credentials, queries, and fragments in the base URL are rejected, and HTTP redirects are never followed so credentials never leak cross-origin.

## Quickstart

```go
package main

import (
	"context"
	"fmt"
	"log"

	cloudthinker "github.com/cloudthinker-ai/cloudthinker-go"
)

type Review struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func main() {
	ctx := context.Background()

	client, err := cloudthinker.NewFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	rawPage, err := client.Review().Reviews().List(ctx, &cloudthinker.ReviewReviewsListQuery{
		Limit: cloudthinker.Ptr[int64](20),
	})
	if err != nil {
		log.Fatal(err)
	}

	page, err := cloudthinker.TypedPage[Review](rawPage)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("loaded %d reviews (request %s)\n", len(page.Items), page.Meta.RequestID)

	// Scope requests to another workspace while sharing the HTTP pool and OAuth state:
	other, err := client.Workspace("ws_123")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("scoped workspace:", other.WorkspaceID())
}
```

## Direct Connection Execution (Read & Approval-Gated Write)

Use `NoAutoRetryOnUnknownOutcome()` for direct connection writes and `WaitForExecution` to poll cursor-streaming execution output until a terminal or `awaiting_approval` state:

```go
type ReadRequest struct {
	Targets         []string `json:"targets"`
	Script          string   `json:"script"`
	Timeout         uint64   `json:"timeout"`
	RunInBackground bool     `json:"run_in_background"`
}

type WriteRequest struct {
	Targets []string `json:"targets"`
	Script  string   `json:"script"`
	Reason  string   `json:"reason"`
}

type Execution struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	NextCursor *int64 `json:"next_cursor"`
}

// 1. Direct read
rawRead, err := client.Connections().Reads().Create(
	ctx,
	cloudthinker.BodyOf(ReadRequest{
		Targets: []string{"prod-pg-ro"},
		Script:  "SELECT count(*) FROM orders;",
		Timeout: 60,
	}),
	cloudthinker.NoAutoRetryOnUnknownOutcome(),
)

// 2. Approval-gated write (stops immediately on awaiting_approval)
rawWrite, err := client.Connections().Writes().Create(
	ctx,
	cloudthinker.BodyOf(WriteRequest{
		Targets: []string{"prod-pg"},
		Script:  "VACUUM ANALYZE orders;",
		Reason:  "Refresh query planner statistics",
	}),
	cloudthinker.NoAutoRetryOnUnknownOutcome(),
)
writeExec, err := cloudthinker.DecodeResponse[Execution](rawWrite)
if cloudthinker.ParseExecutionState(writeExec.Data.Status) == cloudthinker.ExecutionAwaitingApproval {
	// Once an approver approves the request, resume with the execution ID:
	_, err = client.Connections().Writes().Resume(
		ctx,
		writeExec.Data.ID,
		nil,
		cloudthinker.NoAutoRetryOnUnknownOutcome(),
	)
}
```

Run the bundled direct read example:

```bash
go run ./examples/direct_connection_read
```

On Windows PowerShell:

```powershell
go run ./examples/direct_connection_read
```

## Pagination

`Page[T]` and `Pager[T]` support both modern Go 1.23+ range-over-func iteration and classic `Next`/`Value`/`Err` loops.

### Modern Go 1.23+ (`iter.Seq2`)

```go
rawPage, err := client.Review().Reviews().List(ctx, &cloudthinker.ReviewReviewsListQuery{
	Limit: cloudthinker.Ptr[int64](50),
})
if err != nil {
	return err
}
page, err := cloudthinker.TypedPage[Review](rawPage)
if err != nil {
	return err
}

for review, err := range page.All(ctx) {
	if err != nil {
		return err
	}
	fmt.Println(review.ID, review.Status)
}
```

### Classic `Pager` (`Next` / `Value` / `Err`)

```go
pager := page.Pager()
for pager.Next(ctx) {
	review := pager.Value()
	fmt.Println(review.ID, review.Status)
}
if err := pager.Err(); err != nil {
	return err
}
```

## Surface Profiles & Confirmation Hook

All 7 CloudThinker surfaces are supported via `ClientSurface`:
`SurfaceAPI`, `SurfaceCLI`, `SurfaceMCP`, `SurfaceDesktop`, `SurfaceCICD`, `SurfaceEmbed`, and `SurfaceMobile`.

API and CI/CD clients default to no client-side confirmation prompt (ADR-0172). Interactive hosts (CLI, Desktop, Embed, Mobile) can attach a `ConfirmHandler` or `ConfirmFunc` to prompt before write requests are sent. Client-side confirmation is a UX guard and never bypasses server-side policy or approval enforcement.

```go
client, err := cloudthinker.New(
	cloudthinker.WithToken(token),
	cloudthinker.WithWorkspace(workspaceID),
	cloudthinker.WithSurface(
		cloudthinker.NewSurfaceProfile(cloudthinker.SurfaceCLI).
			WithApp("my-ops-tool", "1.4.0"),
	),
	cloudthinker.WithConfirmHandler(cloudthinker.ConfirmFunc(
		func(ctx context.Context, req cloudthinker.ConfirmRequest) (cloudthinker.ConfirmDecision, error) {
			if req.Method == "DELETE" {
				return cloudthinker.ConfirmDeny, nil
			}
			return cloudthinker.ConfirmAllow, nil
		},
	)),
)
```

## Retries & Idempotency

- Every write (`POST`, `PATCH`, `PUT`, `DELETE`) attaches an `Idempotency-Key` (caller-supplied via `WriteOptions.Key`, or a `crypto/rand` UUID v4) kept identical across retries.
- Pass `WriteOptions.ETag` to send `If-Match` for optimistic concurrency control.
- `RetryStandard` (default) retries `429`, server-marked retryable errors, and transient network failures up to `DefaultRetries` (2), honoring `Retry-After` and `RateLimit-Reset` up to 60 seconds with jittered exponential backoff.
- `RetryNoAutoRetryOnUnknownOutcome` refuses to automatically retry network errors, timeouts, or ambiguous server responses (`outcome == "unknown"` or `5xx`) where a write may already have executed.

## Structured Error Handling

Errors are typed and inspectable with `errors.As` and idiomatic status helpers:

```go
_, err := client.Review().Reviews().Get(ctx, "rev_missing")
if err != nil {
	if cloudthinker.IsNotFound(err) {
		fmt.Println("review not found")
		return
	}
	if apiErr, ok := cloudthinker.AsAPIError(err); ok {
		fmt.Printf(
			"api error status=%d category=%s code=%s request_id=%s retryable=%t\n",
			apiErr.StatusCode,
			apiErr.Category,
			apiErr.Code,
			apiErr.RequestID,
			apiErr.Retryable,
		)
	}
}
```

Available error types:
- `*APIError`: structured API error with `StatusCode`, `Category` (open enum), `Code`, `Message`, `RequestID`, `RetryAfter`, `Action`, `ActionTarget`, `Owner`, `Recovery`, `Outcome`, `Retryable`, `Details`, `Fields`, and `Headers`.
- `*ConfigError`: invalid configuration or arguments caught before sending a request.
- `*NetworkError`: transport, timeout, or context cancellation failure (wraps underlying error via `Unwrap()`).
- `*DecodeError`: response JSON decoding failure (wraps underlying error via `Unwrap()`).
- `*ConfirmationDeclinedError`: interactive `ConfirmHandler` declined a write operation.

Helpers: `AsAPIError`, `IsBadRequest`, `IsUnauthorized`, `IsForbidden`, `IsNotFound`, `IsConflict`, `IsRateLimited`, and `IsInternalServerError`.

## Semantic Versioning & Compatibility Policy

This module follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):

- **Pre-1.0 (`v0.x.y`):** Minor releases (`v0.2.0`, `v0.3.0`) may introduce additive operations and controlled API refinements; patch releases (`v0.1.x`) contain backwards-compatible bug fixes and security updates only.
- **1.0+ (`v1.x.y`):** Backwards-compatible within the major version. Breaking changes bump the Go module path major suffix (`/v2`).
- **Open enums & additive fields:** `Category` and `ExecutionState` are open string types so unknown values returned by newer API versions never break older clients.
- **Go version support:** Tracks the two most recent major Go releases plus Go 1.23 as the minimum baseline for `iter.Seq2`.

## Contributing

1. Regenerate `operations_gen.go` whenever `public-v1.json` changes via `sdk/templates/render_go.py` — never hand-edit generated files.
2. Keep the module at zero third-party runtime dependencies.
3. Run formatting, static analysis, and race-enabled tests before submitting changes:

```bash
gofmt -l .
go vet ./...
go test -race -v ./...
```

## Security

- `Client`, `Tokens`, and `OAuthConfig` redact secrets in `String()`, `GoString()`, and `log/slog.LogValuer`.
- Report security vulnerabilities privately to `security@cloudthinker.io` rather than opening a public issue.

## License

Licensed under the MIT License. See the repository `LICENSE` file for details.
