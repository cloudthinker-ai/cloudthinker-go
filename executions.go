package cloudthinker

import (
	"context"
	"math"
	"strings"
	"time"
)

// ExecutionState is an open enum representing the lifecycle state of a direct
// Connection Execution. Unrecognized future backend states are preserved as
// their wire string.
type ExecutionState string

const (
	ExecutionQueued           ExecutionState = "queued"
	ExecutionRunning          ExecutionState = "running"
	ExecutionAwaitingApproval ExecutionState = "awaiting_approval"
	ExecutionSucceeded        ExecutionState = "succeeded"
	ExecutionFailed           ExecutionState = "failed"
	ExecutionCancelled        ExecutionState = "cancelled"
	ExecutionDenied           ExecutionState = "denied"
	ExecutionDeclined         ExecutionState = "declined"
	ExecutionExpired          ExecutionState = "expired"
	ExecutionOutcomeUnknown   ExecutionState = "outcome_unknown"
)

// ParseExecutionState parses a wire execution state string, normalizing known
// aliases and preserving unrecognized future values.
func ParseExecutionState(raw string) ExecutionState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "queued", "pending":
		return ExecutionQueued
	case "running", "in_progress":
		return ExecutionRunning
	case "awaiting_approval":
		return ExecutionAwaitingApproval
	case "succeeded", "completed":
		return ExecutionSucceeded
	case "failed":
		return ExecutionFailed
	case "cancelled", "canceled":
		return ExecutionCancelled
	case "denied":
		return ExecutionDenied
	case "declined":
		return ExecutionDeclined
	case "expired":
		return ExecutionExpired
	case "outcome_unknown":
		return ExecutionOutcomeUnknown
	default:
		return ExecutionState(strings.ToLower(strings.TrimSpace(raw)))
	}
}

// String returns the wire string of the execution state.
func (s ExecutionState) String() string {
	return string(s)
}

// IsTerminal reports whether polling must stop immediately because the
// execution reached a terminal state or requires human approval.
func (s ExecutionState) IsTerminal() bool {
	switch s {
	case ExecutionAwaitingApproval,
		ExecutionSucceeded,
		ExecutionFailed,
		ExecutionCancelled,
		ExecutionDenied,
		ExecutionDeclined,
		ExecutionExpired,
		ExecutionOutcomeUnknown:
		return true
	default:
		return false
	}
}

// ExecutionStopReason explains why WaitForExecution returned control to its caller.
type ExecutionStopReason string

const (
	ExecutionStopTerminal  ExecutionStopReason = "terminal"
	ExecutionStopTimedOut  ExecutionStopReason = "timed_out"
	ExecutionStopCancelled ExecutionStopReason = "cancelled"
	ExecutionStopMaxPolls  ExecutionStopReason = "max_polls_reached"
)

// ExecutionWaitConfig configures polling intervals, backoff, timeout, and poll
// cap for WaitForExecution. Zero-value durations and factors fall back to
// DefaultExecutionWaitConfig().
type ExecutionWaitConfig struct {
	InitialInterval time.Duration
	MaxInterval     time.Duration
	BackoffFactor   float64
	Timeout         time.Duration
	MaxPolls        int
}

// DefaultExecutionWaitConfig returns the standard polling defaults shared
// across CloudThinker SDKs.
func DefaultExecutionWaitConfig() ExecutionWaitConfig {
	return ExecutionWaitConfig{
		InitialInterval: 250 * time.Millisecond,
		MaxInterval:     5 * time.Second,
		BackoffFactor:   1.5,
		Timeout:         120 * time.Second,
		MaxPolls:        0,
	}
}

func (c ExecutionWaitConfig) withDefaults() ExecutionWaitConfig {
	defaults := DefaultExecutionWaitConfig()
	if c.InitialInterval <= 0 {
		c.InitialInterval = defaults.InitialInterval
	}
	if c.MaxInterval <= 0 {
		c.MaxInterval = defaults.MaxInterval
	}
	if c.MaxInterval < c.InitialInterval {
		c.MaxInterval = c.InitialInterval
	}
	if c.BackoffFactor == 0 {
		c.BackoffFactor = defaults.BackoffFactor
	}
	if c.Timeout <= 0 {
		c.Timeout = defaults.Timeout
	}
	return c
}

// ExecutionPollResult is returned by the caller-supplied fetch callback for
// each poll in WaitForExecution.
type ExecutionPollResult[T any] struct {
	State      ExecutionState
	NextCursor string
	Payload    T
	Meta       Meta
}

// ExecutionPollUpdate is emitted to the onUpdate callback after each poll.
type ExecutionPollUpdate[T any] struct {
	Poll    int
	Cursor  string
	State   ExecutionState
	Payload T
	Meta    Meta
}

// ExecutionWaitResult pairs the stop reason with the final poll snapshot (or
// nil if cancelled or timed out before any poll completed).
type ExecutionWaitResult[T any] struct {
	StopReason    ExecutionStopReason
	TerminalState ExecutionState
	FinalUpdate   *ExecutionPollUpdate[T]
}

func pollCursor(current, received string) string {
	if received == "" {
		return current
	}
	if current == "" || strings.Trim(current, "0123456789") != "" || strings.Trim(received, "0123456789") != "" {
		return received
	}
	previous := strings.TrimLeft(current, "0")
	candidate := strings.TrimLeft(received, "0")
	if len(candidate) < len(previous) || (len(candidate) == len(previous) && candidate < previous) {
		return current
	}
	return received
}

// WaitForExecution polls a cursor-streaming execution with bounded exponential
// backoff, honoring context cancellation and timeout immediately (including
// while a fetch is in flight), and stops right away on any terminal or
// awaiting_approval state.
func WaitForExecution[T any](
	ctx context.Context,
	cfg ExecutionWaitConfig,
	fetch func(ctx context.Context, cursor string) (ExecutionPollResult[T], error),
	onUpdate func(ExecutionPollUpdate[T]),
) (ExecutionWaitResult[T], error) {
	if ctx == nil {
		return ExecutionWaitResult[T]{}, &ConfigError{Message: "context must not be nil."}
	}
	if fetch == nil {
		return ExecutionWaitResult[T]{}, &ConfigError{Message: "fetch callback must not be nil."}
	}

	effective := cfg.withDefaults()
	waitCtx, cancel := context.WithTimeout(ctx, effective.Timeout)
	defer cancel()

	interval := effective.InitialInterval
	cursor := ""
	poll := 0
	var lastUpdate *ExecutionPollUpdate[T]

	for {
		if reason, stopped := checkWaitContext(ctx, waitCtx); stopped {
			return ExecutionWaitResult[T]{
				StopReason:  reason,
				FinalUpdate: lastUpdate,
			}, nil
		}

		res, err := fetch(waitCtx, cursor)
		if err != nil {
			if reason, stopped := checkWaitContext(ctx, waitCtx); stopped {
				return ExecutionWaitResult[T]{
					StopReason:  reason,
					FinalUpdate: lastUpdate,
				}, nil
			}
			return ExecutionWaitResult[T]{}, err
		}

		cursor = pollCursor(cursor, res.NextCursor)
		poll++
		update := ExecutionPollUpdate[T]{
			Poll:    poll,
			Cursor:  cursor,
			State:   res.State,
			Payload: res.Payload,
			Meta:    res.Meta,
		}
		if onUpdate != nil {
			onUpdate(update)
		}

		if res.State.IsTerminal() {
			finalCopy := update
			return ExecutionWaitResult[T]{
				StopReason:    ExecutionStopTerminal,
				TerminalState: res.State,
				FinalUpdate:   &finalCopy,
			}, nil
		}

		if effective.MaxPolls > 0 && poll >= effective.MaxPolls {
			finalCopy := update
			return ExecutionWaitResult[T]{
				StopReason:  ExecutionStopMaxPolls,
				FinalUpdate: &finalCopy,
			}, nil
		}

		copyUpdate := update
		lastUpdate = &copyUpdate

		if sleepErr := sleepWithContext(waitCtx, interval); sleepErr != nil {
			reason := ExecutionStopTimedOut
			if ctx.Err() != nil {
				reason = ExecutionStopCancelled
			}
			return ExecutionWaitResult[T]{
				StopReason:  reason,
				FinalUpdate: lastUpdate,
			}, nil
		}

		interval = nextPollInterval(interval, effective.MaxInterval, effective.BackoffFactor)
	}
}

func checkWaitContext(parentCtx, waitCtx context.Context) (ExecutionStopReason, bool) {
	if parentCtx.Err() != nil {
		return ExecutionStopCancelled, true
	}
	if waitCtx.Err() != nil {
		return ExecutionStopTimedOut, true
	}
	return "", false
}

func nextPollInterval(current, maxInterval time.Duration, factor float64) time.Duration {
	if current <= 0 || maxInterval <= 0 {
		return maxInterval
	}
	safeFactor := factor
	if math.IsNaN(safeFactor) || math.IsInf(safeFactor, 0) || safeFactor < 1.0 {
		safeFactor = 1.0
	}
	maxFloat := float64(maxInterval)
	scaled := float64(current) * safeFactor
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled >= maxFloat || scaled <= 0 {
		return maxInterval
	}
	next := time.Duration(scaled)
	if next > maxInterval || next <= 0 {
		return maxInterval
	}
	return next
}
