package cloudthinker

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEffectiveTimeoutRules(t *testing.T) {
	t.Parallel()

	ctxNoDeadline := context.Background()
	ctxLongDeadline, cancelLong := context.WithTimeout(ctxNoDeadline, 180*time.Second)
	defer cancelLong()

	cases := []struct {
		name      string
		transport transport
		ctx       context.Context
		explicit  time.Duration
		floor     time.Duration
		want      time.Duration
		wantErr   bool
	}{
		{
			name: "negative_per_request_returns_config_error",
			transport: transport{
				timeout:           DefaultTimeout,
				hasDefaultTimeout: true,
			},
			ctx:      ctxNoDeadline,
			explicit: -1 * time.Millisecond,
			wantErr:  true,
		},
		{
			name: "per_request_explicit_wins_with_longer_ctx_deadline",
			transport: transport{
				timeout:           DefaultTimeout,
				hasDefaultTimeout: true,
			},
			ctx:      ctxLongDeadline,
			explicit: 500 * time.Millisecond,
			floor:    150 * time.Second,
			want:     500 * time.Millisecond,
		},
		{
			name: "client_explicit_timeout_enforced_with_longer_ctx_deadline",
			transport: transport{
				timeout:           2 * time.Second,
				hasDefaultTimeout: true,
				explicitTimeout:   true,
			},
			ctx:  ctxLongDeadline,
			want: 2 * time.Second,
		},
		{
			name: "client_explicit_timeout_respects_connection_floor_with_ctx_deadline",
			transport: transport{
				timeout:           2 * time.Second,
				hasDefaultTimeout: true,
				explicitTimeout:   true,
			},
			ctx:   ctxLongDeadline,
			floor: 150 * time.Second,
			want:  150 * time.Second,
		},
		{
			name: "implicit_default_defers_to_ctx_deadline",
			transport: transport{
				timeout:           DefaultTimeout,
				hasDefaultTimeout: true,
				explicitTimeout:   false,
			},
			ctx:   ctxLongDeadline,
			floor: 150 * time.Second,
			want:  0,
		},
		{
			name: "implicit_default_applies_max_with_floor_without_ctx_deadline",
			transport: transport{
				timeout:           DefaultTimeout,
				hasDefaultTimeout: true,
				explicitTimeout:   false,
			},
			ctx:   ctxNoDeadline,
			floor: 150 * time.Second,
			want:  150 * time.Second,
		},
		{
			name: "custom_http_client_returns_zero_without_per_request_override",
			transport: transport{
				timeout:           2 * time.Second,
				hasDefaultTimeout: false,
				explicitTimeout:   false,
			},
			ctx:   ctxNoDeadline,
			floor: 150 * time.Second,
			want:  0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.transport.effectiveTimeout(tc.ctx, tc.explicit, tc.floor)
			if tc.wantErr {
				var cfgErr *ConfigError
				if !errors.As(err, &cfgErr) {
					t.Fatalf("expected *ConfigError, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("effectiveTimeout() = %v, want %v", got, tc.want)
			}
		})
	}
}
