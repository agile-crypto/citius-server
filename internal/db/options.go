package db

import (
	"time"

	"gorm.io/gorm"
)

// Option configures a [DB], [SwapSafeDB], or a single DB operation.
type Option func(*options)

type options struct {
	// Construction-time (meaningful only in [New] / [NewSwapSafe]).
	withReadReplicas       []gorm.Dialector // default: nil
	withOplogKey           []byte           // default: nil (oplog disabled)
	withSlowQueryThreshold time.Duration    // default: 200ms
	withMaxOpenConns       int              // default: 0 (unlimited)
	withMaxIdleConns       int              // default: 2
	withConnMaxLifetime    time.Duration    // default: 0 (no limit)
	withCircuitBreaker     CircuitBreaker   // default: nil

	// Per-operation write options.
	withSkipVetForWrite bool            // default: false
	withBeforeWrite     func(any) error // default: nil
	withAfterWrite      func(any) error // default: nil
	withOplogMessage    *OplogMessage   // default: nil
	withColumns         []string        // default: nil (update all non-zero fields)
	withTableName       string          // default: "" (GORM derives from model type)

	// Read options.
	withWhereClause string // default: ""
	withWhereArgs   []any  // default: nil

	// DoTx options.
	withRetryLimit int     // default: 3
	withBackoff    Backoff // default: ConstBackoff{Wait: 20ms}
}

func getDefaultOptions() options {
	return options{
		withSlowQueryThreshold: 200 * time.Millisecond,
		withMaxIdleConns:       2,
		withRetryLimit:         3,
		withBackoff:            ConstBackoff{Wait: 20 * time.Millisecond},
	}
}

func getOpts(opt ...Option) options {
	opts := getDefaultOptions()
	for _, o := range opt {
		if o != nil {
			o(&opts)
		}
	}
	return opts
}

// WithReadReplicas configures one or more read-replica dialectors.
// GORM DBResolver will route SELECT statements to replicas in round-robin order.
// Transactions always use the primary connection.
// Has effect only when passed to [New].
func WithReadReplicas(replicas ...gorm.Dialector) Option {
	return func(o *options) {
		o.withReadReplicas = replicas
	}
}

// WithOplogKey sets the HMAC-SHA256 signing key used for [OplogEntry] records.
// All writes that include [WithOplogMessage] will be signed with this key.
// Has effect only when passed to [New].
func WithOplogKey(key []byte) Option {
	return func(o *options) {
		o.withOplogKey = key
	}
}

// WithSlowQueryThreshold sets the duration above which a query is logged at Warn level.
// Has effect only when passed to [New].
func WithSlowQueryThreshold(d time.Duration) Option {
	return func(o *options) {
		o.withSlowQueryThreshold = d
	}
}

// WithMaxOpenConns sets the maximum number of open connections in the pool.
// Has effect only when passed to [New].
func WithMaxOpenConns(n int) Option {
	return func(o *options) {
		o.withMaxOpenConns = n
	}
}

// WithMaxIdleConns sets the maximum number of idle connections in the pool.
// Has effect only when passed to [New].
func WithMaxIdleConns(n int) Option {
	return func(o *options) {
		o.withMaxIdleConns = n
	}
}

// WithConnMaxLifetime sets the maximum amount of time a connection may be reused.
// Has effect only when passed to [New].
func WithConnMaxLifetime(d time.Duration) Option {
	return func(o *options) {
		o.withConnMaxLifetime = d
	}
}

// WithCircuitBreaker installs a [CircuitBreaker] on the DB.
// Has effect only when passed to [New].
func WithCircuitBreaker(cb CircuitBreaker) Option {
	return func(o *options) {
		o.withCircuitBreaker = cb
	}
}

// WithSkipVetForWrite disables the [core.VetForWriter] check for a single write call.
// Use sparingly — for example, when a model has already been validated by other means.
func WithSkipVetForWrite() Option {
	return func(o *options) {
		o.withSkipVetForWrite = true
	}
}

// WithBeforeWrite registers a hook called before every write operation (Create/Update/Delete).
// fn receives the model being written. Returning a non-nil error aborts the write.
func WithBeforeWrite(fn func(any) error) Option {
	return func(o *options) {
		o.withBeforeWrite = fn
	}
}

// WithAfterWrite registers a hook called after every successful write operation.
// fn receives the model that was written. A non-nil return signals a post-write failure;
// note that the write itself has already been committed at this point.
func WithAfterWrite(fn func(any) error) Option {
	return func(o *options) {
		o.withAfterWrite = fn
	}
}

// WithOplogMessage attaches an [OplogMessage] to a single write operation.
// The corresponding [OplogEntry] is written in the same transaction as the write.
func WithOplogMessage(m *OplogMessage) Option {
	return func(o *options) {
		o.withOplogMessage = m
	}
}

// WithColumns restricts an [Writer.Update] call to the named columns only.
// When not provided, all non-zero fields are updated.
func WithColumns(cols ...string) Option {
	return func(o *options) {
		o.withColumns = cols
	}
}

// WithTableName overrides the GORM-derived table name for a single operation.
func WithTableName(name string) Option {
	return func(o *options) {
		o.withTableName = name
	}
}

// WithWhereClause appends an additional WHERE predicate to a read or write operation.
// args must match the placeholders in where.
func WithWhereClause(where string, args ...any) Option {
	return func(o *options) {
		o.withWhereClause = where
		o.withWhereArgs = args
	}
}

// WithRetryLimit sets the maximum number of transaction retry attempts in [Writer.DoTx].
// The default is 3.
func WithRetryLimit(n int) Option {
	return func(o *options) {
		o.withRetryLimit = n
	}
}

// WithBackoff sets the [Backoff] strategy used between retries in [Writer.DoTx].
// The default is [ConstBackoff] with a 20ms wait.
func WithBackoff(b Backoff) Option {
	return func(o *options) {
		o.withBackoff = b
	}
}
