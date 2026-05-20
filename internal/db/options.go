package db

import (
	"context"
	"time"

	pbs "github.ibm.com/citius/citius-server/gen/go/messages"
	"github.ibm.com/citius/citius-server/internal/provider"
	"gorm.io/gorm"
)

// Option configures a [DB], [SwapSafeDB], or a single DB operation.
type Option func(*options)

const DefaultDomain = "global"

type options struct {
	// Construction-time (meaningful only in [New] / [NewSwapSafe]).
	withReadReplicas       []gorm.Dialector // default: nil
	withSlowQueryThreshold time.Duration    // default: 200ms
	withMaxOpenConns       int              // default: 0 (unlimited)
	withMaxIdleConns       int              // default: 2
	withConnMaxLifetime    time.Duration    // default: 0 (no limit)
	withCircuitBreaker     CircuitBreaker   // default: nil

	// Per-operation write options.
	withSkipVetForWrite bool            // default: false
	withBeforeWrite     func(any) error // default: nil
	withAfterWrite      func(any) error // default: nil
	// Sets up an Operation object to fill upon completion of a DB write operation (create, update, delete).
	withOperation *pbs.Operation
	// Whether an oplog entry should be written after operation is complete.
	// Default: false (no oplog entry will be written).
	withOplog bool
	// Key ID for signing oplog entries. If withOplog is true, this must be set. Default: "" (oplog disabled).
	withOplogKeyID string
	// oplog domain for sharding; default: "global"
	withDomain    string
	withColumns   []string // default: nil (update all non-zero fields)
	withTableName string   // default: "" (GORM derives from model type)

	// Read options.
	withWhereClause string // default: ""
	withWhereArgs   []any  // default: nil

	// DoTx options.
	withRetryLimit int     // default: 3
	withBackoff    Backoff // default: ConstBackoff{Wait: 20ms}

	// MAC options for oplog entries.

	// Function used to compute the MAC of an oplog entry.
	// Default is nil, which means that MAC computation is done with the alternative
	// [provider.Backend] option. At least one of withMacFn or withBackend must be provided when oplog is enabled.
	withMacFn func(ctx context.Context, keyID string, data []byte) ([]byte, error)
	// Backend used to compute the MAC of an oplog entry. The backend must have a key with the ID specified by withOplogKeyID.
	// Default is nil, which means that MAC computation is done with the alternative withMacFn option.
	// At least one of withMacFn or withBackend must be provided when oplog is enabled.
	withBackend provider.Backend
	// Function used to verify the MAC of an oplog entry.
	// Default is nil, which means that MAC verification is done with the alternative provider.Backend option.
	// At least one of withVerifyFn or withBackend must be provided when oplog is enabled.
	withVerifyFn func(ctx context.Context, keyID string, data []byte, mac []byte) (bool, error)
}

func getDefaultOptions() options {
	return options{
		withSlowQueryThreshold: 200 * time.Millisecond,
		withMaxIdleConns:       2,
		withRetryLimit:         3,
		withBackoff:            ConstBackoff{Wait: 20 * time.Millisecond},
		withOplog:              false,
		withOplogKeyID:         "",
		withDomain:             DefaultDomain,
		withMacFn:              nil,
		withBackend:            nil,
		withVerifyFn:           nil,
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

// WithOplogKey sets the mac key ID used to protect oplog entries.
func WithOplogKeyID(keyID string) Option {
	return func(o *options) {
		o.withOplogKeyID = keyID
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
func WithOplog() Option {
	return func(o *options) {
		o.withOplog = true
	}
}

// WithDomain set the oplog domain for sharding. Oplogs with the same domain are
// stored in the same table. The default is "global".
func WithDomain(domain string) Option {
	return func(o *options) {
		o.withDomain = domain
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

// WithMacFn sets a custom function to compute the MAC of an oplog entry.
// This is an alternative to using a provider.Backend (with the WithBackend option) for MAC computation.
// Cannot provide both WithMacFn and WithBackend.
func WithMacFn(macFn func(ctx context.Context, keyID string, data []byte) ([]byte, error)) Option {
	return func(o *options) {
		o.withMacFn = macFn
	}
}

// WithBackend sets a provider.Backend to compute the MAC of an oplog entry.
// The backend must have a key with the ID specified by WithOplogKeyID.
// This is an alternative to using a custom MAC function (with the WithMacFn option) for MAC computation.
// Cannot provide both WithBackend and WithMacFn.
func WithBackend(backend provider.Backend) Option {
	return func(o *options) {
		o.withBackend = backend
	}
}

// WithVerifyFn sets a custom function to verify the MAC of an oplog entry.
// This is an alternative to using a provider.Backend (with the WithBackend option) for MAC verification.
// Cannot provide both WithVerifyFn and WithBackend.
func WithVerifyFn(verifyFn func(ctx context.Context, keyID string, data []byte, mac []byte) (bool, error)) Option {
	return func(o *options) {
		o.withVerifyFn = verifyFn
	}
}

// WithOperation sets up an Operation object that will be filled upon completion of a DB write operation (create, update, delete).
// Typical use:
//
//	op := &pbs.Operation{}
//	err := db.Update(ctx, &model, WithOperation(op))
//	entry, err := db.NewOplogEntry(ctx, version, [op])
//
// Cannot be used if WithOplog is set.
func WithOperation(op *pbs.Operation) Option {
	return func(o *options) {
		o.withOperation = op
	}
}
