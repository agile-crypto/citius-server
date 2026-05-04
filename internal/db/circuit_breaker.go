package db

import "context"

// CircuitBreaker wraps database operations with circuit-breaker semantics.
// When the circuit is open, [CircuitBreaker.Execute] returns [errors.CodeUnavailable]
// without calling fn, preventing cascade failures.
//
// Implementations may use sony/gobreaker, Netflix Hystrix patterns, or any other
// strategy. The interface is intentionally minimal so that multiple implementations
// (in-process, distributed) can satisfy it.
type CircuitBreaker interface {
	// Execute calls fn within the circuit breaker.
	// If the circuit is open, Execute returns an error with CodeUnavailable without
	// calling fn. If fn returns an error, the breaker records a failure. If fn
	// returns nil, the breaker records a success.
	Execute(ctx context.Context, fn func() error) error

	// State returns the current circuit state for observability.
	State() CircuitState
}

// CircuitState is the observable state of a [CircuitBreaker].
type CircuitState int

const (
	// CircuitClosed means the circuit is healthy; calls pass through normally.
	CircuitClosed CircuitState = iota
	// CircuitHalfOpen means the circuit is testing recovery; limited calls are allowed.
	CircuitHalfOpen
	// CircuitOpen means the circuit is tripped; all calls are rejected immediately.
	CircuitOpen
)
