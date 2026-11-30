package dbv2

// Option resolution and option constructors.
//
// White-box: the tests resolve options and read the unexported fields they set,
// so a resolved but never-applied option cannot pass as a correct one.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// Every documented default is present, one assertion per constant.
func TestGetDefaultOptions(t *testing.T) {
	o := getDefaultOptions()

	require.Equal(t, 2, o.withMaxIdleConns, "idle connections must default to 2")
	require.Equal(t, 200*time.Millisecond, o.withSlowQueryThreshold, "slow query must default to 200ms")
	require.Equal(t, 3, o.withRetryLimit, "retry limit must default to 3")
	require.Equal(t, ConstBackoff{Wait: 20 * time.Millisecond}, o.withBackoff, "backoff must default to ConstBackoff{20ms}")
	require.Equal(t, IsolationDefault, o.withTxIsolation, "isolation level")
	require.Zero(t, o.withQueryTimeout, "no layer-imposed deadline by default")
	require.NotNil(t, o.withLogger, "logger")
}

func TestGetOpts_NoOptionsReturnsDefaults(t *testing.T) {
	require.Equal(t, getDefaultOptions(), getOpts())
}

// Nil options are skipped, so a caller may pass a conditionally-built option
// without a guard.
func TestGetOpts_SkipsNilOptions(t *testing.T) {
	require.NotPanics(t, func() {
		require.Equal(t, 5, getOpts(nil, WithRetryLimit(5), nil).withRetryLimit)
	})
}

func TestGetOpts_LastWriteWins(t *testing.T) {
	require.Equal(t, 9, getOpts(WithRetryLimit(5), WithRetryLimit(9)).withRetryLimit)
}

// Construction settings on the base survive into a per-call set that does not
// mention them.
func TestGetOptsFrom_InheritsBase(t *testing.T) {
	breaker := &stubBreaker{}
	base := getOpts(
		WithMaxOpenConns(11),
		WithMaxIdleConns(7),
		WithConnMaxLifetime(time.Minute),
		WithCircuitBreaker(breaker),
		WithSlowQueryThreshold(50*time.Millisecond),
		WithQueryTimeout(time.Second),
	)

	resolved := getOptsFrom(base, WithRetryLimit(1))

	require.Equal(t, 11, resolved.withMaxOpenConns)
	require.Equal(t, 7, resolved.withMaxIdleConns)
	require.Equal(t, time.Minute, resolved.withConnMaxLifetime)
	require.Same(t, breaker, resolved.withCircuitBreaker)
	require.Equal(t, 50*time.Millisecond, resolved.withSlowQueryThreshold)
	require.Equal(t, time.Second, resolved.withQueryTimeout)
	require.Equal(t, 1, resolved.withRetryLimit)
}

// A per-call option overrides the base, and the base itself is unchanged.
func TestGetOptsFrom_OverridesBase(t *testing.T) {
	base := getOpts(WithQueryTimeout(time.Second))
	resolved := getOptsFrom(base, WithQueryTimeout(2*time.Second))

	require.Equal(t, 2*time.Second, resolved.withQueryTimeout)
	require.Equal(t, time.Second, base.withQueryTimeout, "the base must be immutable")
}

// Each construction option sets its own field and touches no other.
func TestConstructionOptions_SetFields(t *testing.T) {
	tests := []struct {
		name string
		opt  Option
		want func(o *options)
	}{
		{"WithMaxOpenConns", WithMaxOpenConns(42), func(o *options) { o.withMaxOpenConns = 42 }},
		{"WithMaxIdleConns", WithMaxIdleConns(9), func(o *options) { o.withMaxIdleConns = 9 }},
		{"WithConnMaxLifetime", WithConnMaxLifetime(3 * time.Minute), func(o *options) { o.withConnMaxLifetime = 3 * time.Minute }},
		{"WithSlowQueryThreshold", WithSlowQueryThreshold(11 * time.Millisecond), func(o *options) { o.withSlowQueryThreshold = 11 * time.Millisecond }},
		{"WithQueryTimeout", WithQueryTimeout(5 * time.Second), func(o *options) { o.withQueryTimeout = 5 * time.Second }},
		{"WithDebug", WithDebug(), func(o *options) { o.withDebug = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := getDefaultOptions()
			tc.want(&want)
			require.Equal(t, want, getOpts(tc.opt),
				"%s must set its own field and leave every other at its default", tc.name)
		})
	}
}

func TestWithCircuitBreaker_StoresBreaker(t *testing.T) {
	cb := &stubBreaker{}
	require.Same(t, cb, getOpts(WithCircuitBreaker(cb)).withCircuitBreaker)
}

// 0 means "no retries" and must be distinguishable from unset.
func TestWithRetryLimit_StoresLimit(t *testing.T) {
	require.Equal(t, DefaultRetryLimit, getOpts().withRetryLimit)
	require.Equal(t, 5, getOpts(WithRetryLimit(5)).withRetryLimit)
	require.Equal(t, 0, getOpts(WithRetryLimit(0)).withRetryLimit)
}

func TestWithBackoff_StoresStrategy(t *testing.T) {
	b := ExpBackoff{Base: time.Millisecond, Cap: time.Second}
	require.Equal(t, b, getOpts(WithBackoff(b)).withBackoff)
}

// The stored classifier is the one isRetryable consults.
func TestWithRetryable_StoresClassifier(t *testing.T) {
	called := false
	o := getOpts(WithRetryable(func(error) bool {
		called = true
		return true
	}))

	require.NotNil(t, o.withRetryable)
	require.True(t, isRetryable(o, errWith(errors.CodeNotFound)))
	require.True(t, called)
}

func TestWithTxIsolation_StoresLevel(t *testing.T) {
	for _, level := range []IsolationLevel{
		IsolationDefault, IsolationReadCommitted, IsolationRepeatableRead,
		IsolationSerializable, IsolationReadOnlyDeferrable,
	} {
		require.Equal(t, level, getOpts(WithTxIsolation(level)).withTxIsolation)
	}
}

func TestWithReadOnly_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withReadOnly)
	require.True(t, getOpts(WithReadOnly()).withReadOnly)
}

func TestWithNestedTransaction_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withNestedTransaction)
	require.True(t, getOpts(WithNestedTransaction()).withNestedTransaction)
}
