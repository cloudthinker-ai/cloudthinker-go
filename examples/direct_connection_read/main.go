package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	cloudthinker "github.com/cloudthinker-ai/cloudthinker-go"
)

type targetList struct {
	Items []targetItem `json:"items"`
}

type targetItem struct {
	Prefix      string `json:"prefix"`
	ReadEnabled bool   `json:"read_enabled"`
}

type readRequest struct {
	Targets         []string `json:"targets"`
	Script          string   `json:"script"`
	Timeout         uint64   `json:"timeout"`
	RunInBackground bool     `json:"run_in_background"`
}

type executionRecord struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	ReturnCode *int64 `json:"return_code"`
	NextCursor *int64 `json:"next_cursor"`
}

type directReadSummary struct {
	Target      string `json:"target"`
	ExecutionID string `json:"execution_id"`
	Status      string `json:"status"`
	ReturnCode  *int64 `json:"return_code,omitempty"`
	RequestID   string `json:"request_id,omitempty"`
}

func run(ctx context.Context) error {
	if os.Getenv("CLOUDTHINKER_TOKEN") == "" {
		return &cloudthinker.ConfigError{Message: "Set CLOUDTHINKER_TOKEN."}
	}
	if os.Getenv("CLOUDTHINKER_WORKSPACE") == "" {
		return &cloudthinker.ConfigError{Message: "Set CLOUDTHINKER_WORKSPACE."}
	}

	client, err := cloudthinker.NewFromEnv(
		cloudthinker.WithSurface(
			cloudthinker.NewSurfaceProfile(cloudthinker.SurfaceAPI).
				WithApp("direct-read-example", "1.0.0"),
		),
	)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	rawTargets, err := client.Connections().Targets().List(ctx)
	if err != nil {
		return fmt.Errorf("list connection targets: %w", err)
	}
	targets, err := cloudthinker.DecodeResponse[targetList](rawTargets)
	if err != nil {
		return fmt.Errorf("decode connection targets: %w", err)
	}

	selectedPrefix := ""
	for _, item := range targets.Data.Items {
		if item.ReadEnabled {
			selectedPrefix = item.Prefix
			break
		}
	}
	if selectedPrefix == "" {
		return &cloudthinker.ConfigError{Message: "No readable Connection target found."}
	}

	reqBody := cloudthinker.BodyOf(readRequest{
		Targets:         []string{selectedPrefix},
		Script:          `echo "direct read ok"`,
		Timeout:         120,
		RunInBackground: false,
	})
	rawStarted, err := client.Connections().Reads().Create(
		ctx,
		reqBody,
		cloudthinker.NoAutoRetryOnUnknownOutcome(),
	)
	if err != nil {
		return fmt.Errorf("create direct read: %w", err)
	}
	started, err := cloudthinker.DecodeResponse[executionRecord](rawStarted)
	if err != nil {
		return fmt.Errorf("decode direct read response: %w", err)
	}

	finalExec := started.Data
	finalRequestID := started.Meta.RequestID

	if !cloudthinker.ParseExecutionState(started.Data.Status).IsTerminal() {
		executionID := started.Data.ID
		waitResult, err := cloudthinker.WaitForExecution(
			ctx,
			cloudthinker.DefaultExecutionWaitConfig(),
			func(pollCtx context.Context, cursor string) (cloudthinker.ExecutionPollResult[executionRecord], error) {
				since := int64(0)
				if cursor != "" {
					if parsed, parseErr := strconv.ParseInt(cursor, 10, 64); parseErr == nil {
						since = parsed
					}
				}
				rawPoll, pollErr := client.Connections().Executions().Get(
					pollCtx,
					executionID,
					&cloudthinker.ConnectionsExecutionsGetQuery{
						Since: cloudthinker.Ptr(since),
					},
				)
				if pollErr != nil {
					return cloudthinker.ExecutionPollResult[executionRecord]{}, pollErr
				}
				poll, decodeErr := cloudthinker.DecodeResponse[executionRecord](rawPoll)
				if decodeErr != nil {
					return cloudthinker.ExecutionPollResult[executionRecord]{}, decodeErr
				}
				nextCursor := ""
				if poll.Data.NextCursor != nil {
					nextCursor = strconv.FormatInt(*poll.Data.NextCursor, 10)
				}
				return cloudthinker.ExecutionPollResult[executionRecord]{
					State:      cloudthinker.ParseExecutionState(poll.Data.Status),
					NextCursor: nextCursor,
					Payload:    poll.Data,
					Meta:       poll.Meta,
				}, nil
			},
			nil,
		)
		if err != nil {
			return fmt.Errorf("wait for execution: %w", err)
		}
		if waitResult.FinalUpdate != nil {
			finalExec = waitResult.FinalUpdate.Payload
			if waitResult.FinalUpdate.Meta.RequestID != "" {
				finalRequestID = waitResult.FinalUpdate.Meta.RequestID
			}
		}
	}

	summary := directReadSummary{
		Target:      selectedPrefix,
		ExecutionID: finalExec.ID,
		Status:      finalExec.Status,
		ReturnCode:  finalExec.ReturnCode,
		RequestID:   finalRequestID,
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("encode summary: %w", err)
	}
	_, err = fmt.Println(string(encoded))
	return err
}

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
