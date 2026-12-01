package db

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// TxHandler is the unit of work run by [Handle.DoTx]. tx is scoped to the
// transaction and must not escape the handler. A non-nil return rolls back; nil
// commits.
type TxHandler func(ctx context.Context, tx Handle) error

// Handle is what a repository depends on. *[DB] satisfies it, and so does the
// transaction-scoped handle [Handle.DoTx] passes to its handler, so a repository
// method that takes a Handle runs unchanged on its own or inside a caller's
// transaction.
//
// Repositories use GORM directly through [Handle.Execute]. The *gorm.DB handed
// to fn must not outlive the call: keeping it bypasses the circuit breaker, the
// query timeout and the transaction boundary.
type Handle interface {
	// Execute runs fn with the handle's *gorm.DB: the connection pool outside a
	// transaction, the transaction inside one.
	//
	// It applies the circuit breaker and the query timeout around fn, and
	// translates the error fn returns into an *errors.Error with a stable code
	// (spec §5.1). An error fn returns that already carries a code keeps it.
	//
	// Available options:
	//   - [WithQueryTimeout] — per-call deadline.
	Execute(ctx context.Context, fn func(tx *gorm.DB) error, opt ...Option) error

	// DoTx runs fn as one transaction, retrying the whole unit of work on a
	// retryable failure (spec §4).
	//
	// On a transaction-scoped handle it joins the outer transaction by default:
	// no BEGIN, no COMMIT, no retry loop. [WithNestedTransaction] opens a
	// savepoint instead.
	//
	// Available options:
	//   - [WithRetryLimit], [WithBackoff], [WithRetryable] — the retry policy.
	//   - [WithTxIsolation] — isolation level, applied before the first statement.
	//   - [WithReadOnly] — read-only transaction.
	//   - [WithNestedTransaction] — savepoint instead of joining.
	//   - [WithQueryTimeout] — deadline on each attempt.
	DoTx(ctx context.Context, fn TxHandler, opt ...Option) error

	// IsTx reports whether the handle is transaction-scoped.
	IsTx() bool

	// Now returns the current time, UTC, truncated to the millisecond, from the
	// process clock with no database round trip. Repositories take it once per
	// row write and use that one value for the column and anything derived from
	// it (spec §4.4).
	Now(ctx context.Context) (time.Time, error)

	// Dialect reports the active dialect, for the portability rules of spec §5.2.
	Dialect() Dialect
}

var _ Handle = (*DB)(nil)
