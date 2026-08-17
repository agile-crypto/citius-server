package dbv2

// §7 — Backoff.
//
// Jitter makes any single sample meaningless, so every ExpBackoff test draws many
// samples per attempt and asserts on the distribution's bounds rather than on one
// value.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// samplesPerAttempt is the number of draws taken per attempt number. Large enough
// that a distribution collapsed to a single value is caught, small enough to stay
// instant.
const samplesPerAttempt = 500

// 7.1 — ConstBackoff returns Wait regardless of the attempt.
func TestConstBackoff_ConstantAcrossAttempts(t *testing.T) {
	b := ConstBackoff{Wait: 17 * time.Millisecond}
	for _, attempt := range []int{0, 1, 5, 100} {
		require.Equal(t, 17*time.Millisecond, b.Next(attempt), "attempt %d", attempt)
	}
}

// 7.2 — the zero value returns 0 and does not panic.
func TestConstBackoff_ZeroWait(t *testing.T) {
	var b ConstBackoff
	require.NotPanics(t, func() {
		require.Zero(t, b.Next(0))
		require.Zero(t, b.Next(42))
	})
}

// 7.3 — every sample lies within [0, min(Cap, Base<<attempt)].
func TestExpBackoff_WithinCeiling(t *testing.T) {
	base, capped := 10*time.Millisecond, 500*time.Millisecond
	b := ExpBackoff{Base: base, Cap: capped}

	for attempt := 0; attempt <= 10; attempt++ {
		ceiling := capped
		if shifted := base << uint(attempt); shifted > 0 && shifted < capped {
			ceiling = shifted
		}
		for i := 0; i < samplesPerAttempt; i++ {
			d := b.Next(attempt)
			require.GreaterOrEqual(t, d, time.Duration(0), "attempt %d", attempt)
			require.LessOrEqual(t, d, ceiling, "attempt %d", attempt)
		}
	}
}

// 7.4 — a large attempt never exceeds the cap and never overflows the shift into
// a negative duration.
func TestExpBackoff_NeverExceedsCap(t *testing.T) {
	b := ExpBackoff{Base: 100 * time.Millisecond, Cap: 200 * time.Millisecond}

	for i := 0; i < samplesPerAttempt; i++ {
		d := b.Next(100)
		require.GreaterOrEqual(t, d, time.Duration(0))
		require.LessOrEqual(t, d, 200*time.Millisecond)
	}
}

// 7.5 — the observed maximum is non-decreasing in the attempt number until it
// saturates at Cap.
func TestExpBackoff_CeilingGrows(t *testing.T) {
	b := ExpBackoff{Base: time.Millisecond, Cap: 256 * time.Millisecond}

	var prev time.Duration
	for attempt := 0; attempt <= 8; attempt++ {
		var maximum time.Duration
		for i := 0; i < samplesPerAttempt; i++ {
			if d := b.Next(attempt); d > maximum {
				maximum = d
			}
		}
		require.GreaterOrEqual(t, maximum, prev,
			"observed maximum must not shrink from attempt %d to %d", attempt-1, attempt)
		require.LessOrEqual(t, maximum, 256*time.Millisecond)
		prev = maximum
	}
}

// 7.6 — the zero value applies Base 20ms and Cap 1s rather than returning 0
// forever.
func TestExpBackoff_ZeroValueDefaults(t *testing.T) {
	var b ExpBackoff

	var maximum time.Duration
	nonZero := false
	for i := 0; i < samplesPerAttempt; i++ {
		d := b.Next(0)
		if d > 0 {
			nonZero = true
		}
		if d > maximum {
			maximum = d
		}
	}

	require.True(t, nonZero, "the zero value must not return 0 forever")
	require.LessOrEqual(t, maximum, DefaultBackoffWait, "attempt 0 must be bounded by Base")

	// The cap default shows itself at an attempt whose ceiling would otherwise
	// exceed one second.
	high := time.Duration(0)
	for i := 0; i < samplesPerAttempt; i++ {
		if d := b.Next(20); d > high {
			high = d
		}
	}
	require.LessOrEqual(t, high, DefaultExpBackoffCap)
	require.Equal(t, time.Second, DefaultExpBackoffCap)
}

// 7.7 — repeated calls yield more than one distinct value. Without this, a
// "backoff" returning the ceiling every time passes every other test while
// providing no desynchronization at all.
func TestExpBackoff_ProducesJitter(t *testing.T) {
	b := ExpBackoff{Base: 10 * time.Millisecond, Cap: time.Second}

	seen := map[time.Duration]struct{}{}
	for i := 0; i < samplesPerAttempt; i++ {
		seen[b.Next(3)] = struct{}{}
	}
	require.Greater(t, len(seen), 1, "Next must jitter, not return a fixed delay")
}

// 7.8 — no attempt value, including a negative one, produces a negative duration.
func TestExpBackoff_NonNegative(t *testing.T) {
	b := ExpBackoff{Base: 5 * time.Millisecond, Cap: 50 * time.Millisecond}

	for _, attempt := range []int{-100, -1, 0, 1, 31, 62, 63, 64, 1000} {
		for i := 0; i < 50; i++ {
			require.GreaterOrEqual(t, b.Next(attempt), time.Duration(0), "attempt %d", attempt)
		}
	}
}
