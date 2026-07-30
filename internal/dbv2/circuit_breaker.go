package dbv2

import "context"

// CircuitBreaker guards this layer's own database edge, so a degraded database
// sheds load instead of accumulating blocked callers.
//
// It exists for gray failure — a database that is slow or dropping work while
// still accepting connections — which is worse than a clean outage, because
// naive callers keep queueing against it until the pool and then the request
// budget are exhausted. An open circuit converts that into an immediate
// CodeUnavailable, which a caller can act on.
//
// The interface is deliberately minimal so that an in-process implementation
// (sony/gobreaker and similar) and a distributed one both satisfy it. Trip
// thresholds, failure-rate windows and recovery timing are the implementation's
// configuration, never this layer's policy.
//
// Note the scope: this breaker protects the database dependency only. Breakers on
// other external dependencies belong to the application.
type CircuitBreaker interface {
	// Execute runs fn under the breaker.
	//
	// When the circuit is open it returns an error with CodeUnavailable without
	// calling fn. Otherwise it calls fn and records the outcome as a success or a
	// failure, which is what drives the state transitions.
	Execute(ctx context.Context, fn func() error) error

	// State reports the current state, for metrics and health endpoints. It is an
	// observation only: callers must not branch on it to decide whether to issue
	// an operation, because the state can change between the check and the call.
	State() CircuitState
}

// CircuitState is the observable state of a [CircuitBreaker].
type CircuitState int

const (
	// CircuitClosed is the healthy state: calls pass through and outcomes are
	// recorded.
	CircuitClosed CircuitState = iota

	// CircuitHalfOpen is the probing state entered after a cooldown: a limited
	// number of calls are admitted to test whether the database has recovered.
	// A failure re-opens the circuit; enough successes close it.
	CircuitHalfOpen

	// CircuitOpen is the tripped state: every call is rejected immediately with
	// CodeUnavailable, giving the database room to recover.
	CircuitOpen
)

// String implements fmt.Stringer for log and metric labels.
func (s CircuitState) String() string {
	switch s {
	case CircuitClosed:
		return "closed"
	case CircuitHalfOpen:
		return "half-open"
	case CircuitOpen:
		return "open"
	default:
		return "unknown"
	}
}
