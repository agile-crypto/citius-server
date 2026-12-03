package db

import (
	"database/sql"
	"log/slog"
	"time"
)

// Option configures a [DB] or a single call.
//
// Construction options are resolved once by [Open] / [New] and frozen on the
// handle. The others are resolved per call, layered over the handle's defaults.
// An option a method does not use is ignored.
type Option func(*options)

// Defaults applied by [getDefaultOptions].
const (
	// DefaultRetryLimit is the number of retries [Handle.DoTx] performs when
	// [WithRetryLimit] is not given.
	DefaultRetryLimit = 3

	// DefaultSlowQueryThreshold is the duration above which a statement is
	// logged at Warn level when [WithSlowQueryThreshold] is not given.
	DefaultSlowQueryThreshold = 200 * time.Millisecond

	// DefaultMaxIdleConns is the idle-connection cap when [WithMaxIdleConns] is
	// not given.
	DefaultMaxIdleConns = 2

	// DefaultBackoffWait is the fixed delay of the default [ConstBackoff].
	DefaultBackoffWait = 20 * time.Millisecond
)

// IsolationLevel is the transaction isolation level requested by
// [WithTxIsolation]. It is applied before the transaction's first statement.
type IsolationLevel int

const (
	// IsolationDefault leaves the level to the database (READ COMMITTED on
	// PostgreSQL, serializable on SQLite).
	IsolationDefault IsolationLevel = iota

	// IsolationReadCommitted is READ COMMITTED. PostgreSQL only.
	IsolationReadCommitted

	// IsolationRepeatableRead is REPEATABLE READ. PostgreSQL only.
	IsolationRepeatableRead

	// IsolationSerializable is SERIALIZABLE, for multi-row invariants that
	// version checks do not cover.
	IsolationSerializable

	// IsolationReadOnlyDeferrable is SERIALIZABLE READ ONLY DEFERRABLE, for long
	// conflict-free reports. PostgreSQL only.
	IsolationReadOnlyDeferrable
)

// RetryableFn classifies an error as worth retrying, see [WithRetryable].
type RetryableFn func(error) bool

// options is the resolved option set. Zero values mean "not requested"; the
// defaults that are not the zero value are installed by [getDefaultOptions].
type options struct {
	// --- construction -------------------------------------------------------
	withMaxOpenConns       int
	withMaxIdleConns       int
	withConnMaxLifetime    time.Duration
	withCircuitBreaker     CircuitBreaker
	withSlowQueryThreshold time.Duration
	withDebug              bool
	withLogger             *slog.Logger

	// --- construction default, per call -------------------------------------
	withQueryTimeout time.Duration

	// --- transaction control ------------------------------------------------
	withRetryLimit        int
	withBackoff           Backoff
	withRetryable         RetryableFn
	withTxIsolation       IsolationLevel
	withReadOnly          bool
	withNestedTransaction bool
}

// getDefaultOptions returns the option set used when no Option is supplied.
func getDefaultOptions() options {
	return options{
		withMaxIdleConns:       DefaultMaxIdleConns,
		withSlowQueryThreshold: DefaultSlowQueryThreshold,
		withLogger:             slog.Default(),
		withRetryLimit:         DefaultRetryLimit,
		withBackoff:            ConstBackoff{Wait: DefaultBackoffWait},
		withTxIsolation:        IsolationDefault,
	}
}

// getOpts resolves opt over the defaults. Nil options are skipped, so callers
// may pass a conditionally-constructed option without a guard.
func getOpts(opt ...Option) options {
	return getOptsFrom(getDefaultOptions(), opt...)
}

// getOptsFrom resolves opt over base rather than over the package defaults. It
// is how a per-call option set inherits the handle's construction-time
// configuration (pool, breaker, logging, default query timeout).
func getOptsFrom(base options, opt ...Option) options {
	resolved := base
	for _, o := range opt {
		if o != nil {
			o(&resolved)
		}
	}
	return resolved
}

// ---------------------------------------------------------------------------
// Construction (Open, New)
// ---------------------------------------------------------------------------

// WithMaxOpenConns caps the total number of open pooled connections, bounding
// database-side resource use and back-pressuring the application instead of the
// database. Zero (the default) means unlimited.
//
// Should always be set explicitly in production. Has effect only in [Open] /
// [New].
func WithMaxOpenConns(n int) Option {
	return func(o *options) { o.withMaxOpenConns = n }
}

// WithMaxIdleConns caps the number of retained idle connections. Default
// [DefaultMaxIdleConns]. Has effect only in [Open] / [New].
func WithMaxIdleConns(n int) Option {
	return func(o *options) { o.withMaxIdleConns = n }
}

// WithConnMaxLifetime forces periodic connection recycling, so the pool picks up
// a failover, a DNS change or a credential rotation instead of pinning to a dead
// primary. Zero (the default) means connections are reused indefinitely.
//
// Should always be set in production. Has effect only in [Open] / [New].
func WithConnMaxLifetime(d time.Duration) Option {
	return func(o *options) { o.withConnMaxLifetime = d }
}

// WithCircuitBreaker installs a [CircuitBreaker] in front of [Handle.Execute],
// [Handle.DoTx] and [DB.Ping], so a degraded database produces an immediate
// CodeUnavailable rather than a pile-up on a saturated pool.
//
// Trip thresholds are the breaker implementation's concern, not this layer's.
// Has effect only in [Open] / [New].
func WithCircuitBreaker(cb CircuitBreaker) Option {
	return func(o *options) { o.withCircuitBreaker = cb }
}

// WithSlowQueryThreshold sets the duration above which a statement is logged at
// Warn level as "slow query". Default [DefaultSlowQueryThreshold]. Has effect
// only in [Open] / [New].
func WithSlowQueryThreshold(d time.Duration) Option {
	return func(o *options) { o.withSlowQueryThreshold = d }
}

// WithDebug enables verbose per-statement logging.
//
// For local development and targeted incident debugging. Never a production
// default: it logs statement text for every query. Has effect only in [Open] /
// [New].
func WithDebug() Option {
	return func(o *options) { o.withDebug = true }
}

// WithLogger sets the slog logger GORM's logs are routed to. Default
// slog.Default(). Has effect only in [Open] / [New].
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.withLogger = logger }
}

// WithQueryTimeout sets a deadline on [Handle.Execute] and on each
// [Handle.DoTx] attempt, bounding how long a statement may hold locks. Zero (the
// default) means no layer-imposed deadline.
//
// Set a default in [Open] and override it per call on operations that
// legitimately run longer (a migration, a large report).
func WithQueryTimeout(d time.Duration) Option {
	return func(o *options) { o.withQueryTimeout = d }
}

// ---------------------------------------------------------------------------
// Transaction control (DoTx)
// ---------------------------------------------------------------------------

// WithRetryLimit bounds the number of retries [Handle.DoTx] performs after the
// initial attempt. Default [DefaultRetryLimit]. Exhaustion returns
// CodeUnavailable wrapping the last cause.
func WithRetryLimit(n int) Option {
	return func(o *options) { o.withRetryLimit = n }
}

// WithBackoff selects the delay curve between retry attempts. Default is
// [ConstBackoff] with [DefaultBackoffWait]. Use [ExpBackoff] for anything
// concurrent.
func WithBackoff(b Backoff) Option {
	return func(o *options) { o.withBackoff = b }
}

// WithRetryable replaces the default retry classifier.
//
// The layer owns the retry loop; this option is how the caller owns the policy.
// The default classifier retries CodeConflict: a lost version race
// ([ErrStaleVersion]), a serialization failure ([ErrSerializationFailure]) or a
// deadlock ([ErrDeadlock]).
func WithRetryable(fn RetryableFn) Option {
	return func(o *options) { o.withRetryable = fn }
}

// WithTxIsolation sets the transaction's isolation level, applied before its
// first statement. A dialect that does not provide the level refuses it with
// CodeNotImplemented (SQLite accepts only [IsolationDefault] and
// [IsolationSerializable]).
func WithTxIsolation(level IsolationLevel) Option {
	return func(o *options) { o.withTxIsolation = level }
}

// WithReadOnly marks the transaction read-only, so an accidental write fails.
// Enforced on both dialects (spec §4.3).
func WithReadOnly() Option {
	return func(o *options) { o.withReadOnly = true }
}

// WithNestedTransaction makes [Handle.DoTx] open a savepoint inside an existing
// transaction instead of joining it.
//
// Without it — the default — DoTx joins: the handler runs on the existing
// transaction, issues no BEGIN and no COMMIT, runs no retry loop, and a handler
// error propagates so the owner of the transaction can roll the whole unit of
// work back.
//
// With it, a SAVEPOINT is established before the handler and rolled back to on
// failure, leaving the outer transaction alive; the inner attempt may be retried
// under [WithRetryLimit]. Outside any transaction the option has no effect.
func WithNestedTransaction() Option {
	return func(o *options) { o.withNestedTransaction = true }
}

// SQLIsolationLevel maps an [IsolationLevel] onto the database/sql level a
// [Driver] begins the transaction with.
//
// [IsolationReadOnlyDeferrable] maps to SERIALIZABLE; the DEFERRABLE half is the
// PostgreSQL driver's to emit, since database/sql cannot express it.
func (l IsolationLevel) SQLIsolationLevel() sql.IsolationLevel {
	switch l {
	case IsolationReadCommitted:
		return sql.LevelReadCommitted
	case IsolationRepeatableRead:
		return sql.LevelRepeatableRead
	case IsolationSerializable, IsolationReadOnlyDeferrable:
		return sql.LevelSerializable
	default:
		return sql.LevelDefault
	}
}
