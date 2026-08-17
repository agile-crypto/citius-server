package dbv2

// §8 — Circuit breaker.
//
// Only 8.1 and 8.2 belong to phase 0: the rest of the section verifies breaker
// *wiring* through the operations, which lands with phase 5.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// 8.1 — CircuitState.String, including an out-of-range value.
func TestCircuitState_String(t *testing.T) {
	tests := []struct {
		name  string
		state CircuitState
		want  string
	}{
		{"closed", CircuitClosed, "closed"},
		{"half-open", CircuitHalfOpen, "half-open"},
		{"open", CircuitOpen, "open"},
		{"out of range", CircuitState(99), "unknown"},
		{"negative", CircuitState(-1), "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.state.String())
		})
	}
}

// 8.2 — a sanity check on the helper itself: a closed breaker calls fn and counts
// it. Every phase-5 breaker test rests on this being true.
func TestStubBreaker_ClosedPassesThrough(t *testing.T) {
	ctx := context.Background()
	b := &stubBreaker{}

	ran := false
	require.NoError(t, b.Execute(ctx, func() error {
		ran = true
		return nil
	}))

	require.True(t, ran, "a closed breaker must call fn")
	require.Equal(t, 1, b.Calls)
	require.Equal(t, 1, b.Passed)
	require.Equal(t, CircuitClosed, b.State())

	// The open case is the helper's other half, and the one the phase-5 tests
	// depend on for "fn was never invoked".
	b.Open = true
	ran = false
	require.Error(t, b.Execute(ctx, func() error {
		ran = true
		return nil
	}))
	require.False(t, ran, "an open breaker must not call fn")
	require.Equal(t, 2, b.Calls)
	require.Equal(t, 1, b.Passed)
	require.Equal(t, CircuitOpen, b.State())
}
