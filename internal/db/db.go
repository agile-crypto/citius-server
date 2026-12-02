package db

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// DB owns the connection pool and implements [Handle].
//
// The same type is used for the transaction-scoped handle [Handle.DoTx] hands to
// its handler: a shallow copy carrying the transaction's *gorm.DB and a
// [txConfig]. Only the transaction plumbing constructs one, so "am I in a
// transaction" is a property of the value a method received.
//
// A DB is safe for concurrent use; a transaction-scoped handle is not, as the
// transaction it carries is not.
type DB struct {
	// underlying is the pool, or the transaction on a transaction-scoped handle.
	underlying *gorm.DB
	// driver supplies everything dialect-specific.
	driver Driver
	// opts is resolved once at construction and immutable after.
	opts options
	// tx is non-nil exactly on a transaction-scoped handle.
	tx *txConfig
}

// New opens a database connection through driver and returns a ready [DB].
//
// Applications call the dialect package's Open (internal/db/postgres,
// internal/db/sqlite), which builds the driver and calls New; New itself names no
// database driver.
//
// It configures GORM (UTC clock, error translation, the slog logger), the
// connection pool, and confirms connectivity with [DB.Ping] before returning, so
// a non-nil DB is always a live one.
//
// Available options:
//   - [WithMaxOpenConns], [WithMaxIdleConns], [WithConnMaxLifetime] — pool.
//   - [WithCircuitBreaker]     — fail fast when the database is degraded.
//   - [WithLogger]             — slog logger for GORM's logs.
//   - [WithSlowQueryThreshold] — Warn-level logging above this duration.
//   - [WithDebug]              — verbose per-statement logging.
//   - [WithQueryTimeout]       — default per-call deadline.
func New(ctx context.Context, driver Driver, opt ...Option) (*DB, error) {
	const op errors.Op = "db.New"

	if driver == nil || driver.Dialector() == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "driver must not be nil")
	}
	if driver.Dialect() == DialectUnknown {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "driver reports an unknown dialect")
	}

	opts := getOpts(opt...)

	gormDB, err := gorm.Open(driver.Dialector(), &gorm.Config{
		Logger: newGORMLogger(opts.withLogger, opts.withSlowQueryThreshold, opts.withDebug),

		// One UTC clock for GORM's own timestamps (autoCreateTime, autoUpdateTime).
		NowFunc: func() time.Time { return time.Now().UTC() },

		// Let the dialector fold driver-specific unique and foreign-key codes
		// onto gorm.ErrDuplicatedKey / gorm.ErrForeignKeyViolated, which
		// classifyError reads without knowing the driver.
		TranslateError: true,

		// DisableNestedTransaction is deliberately left at its default (false):
		// it is what lets GORM emit the SAVEPOINT of WithNestedTransaction, and
		// once enabled it cannot be turned off per call.
	})
	if err != nil {
		return nil, wrapError(ctx, op, driver, err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, wrapError(ctx, op, driver, err)
	}
	if opts.withMaxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(opts.withMaxOpenConns)
	}
	if opts.withMaxIdleConns > 0 {
		sqlDB.SetMaxIdleConns(opts.withMaxIdleConns)
	}
	if opts.withConnMaxLifetime > 0 {
		sqlDB.SetConnMaxLifetime(opts.withConnMaxLifetime)
	}

	db := newDB(gormDB, driver, opts, nil)

	if err := db.Ping(ctx); err != nil {
		_ = db.Close()
		return nil, errors.Wrap(ctx, op, err)
	}
	return db, nil
}

// newDB wraps an existing GORM handle without opening a connection or touching
// pool configuration. It is the constructor of transaction-scoped handles.
func newDB(gormDB *gorm.DB, driver Driver, opts options, tx *txConfig) *DB {
	return &DB{underlying: gormDB, driver: driver, opts: opts, tx: tx}
}

// Ping verifies that the database is reachable with a real round trip, under the
// circuit breaker.
//
// Available options:
//   - [WithQueryTimeout] — bound the round trip.
func (db *DB) Ping(ctx context.Context, opt ...Option) error {
	const op errors.Op = "db.(DB).Ping"

	opts := getOptsFrom(db.opts, opt...)
	return db.guard(ctx, op, opts, func(ctx context.Context) error {
		sqlDB, err := db.underlying.DB()
		if err != nil {
			return wrapError(ctx, op, db.driver, err)
		}
		return wrapError(ctx, op, db.driver, sqlDB.PingContext(ctx))
	})
}

// Close releases all pooled connections.
func (db *DB) Close() error {
	const op errors.Op = "db.(DB).Close"
	ctx := context.Background()

	sqlDB, err := db.underlying.DB()
	if err != nil {
		return wrapError(ctx, op, db.driver, err)
	}
	return wrapError(ctx, op, db.driver, sqlDB.Close())
}

// Execute implements [Handle.Execute].
func (db *DB) Execute(ctx context.Context, fn func(tx *gorm.DB) error, opt ...Option) error {
	const op errors.Op = "db.(DB).Execute"

	if fn == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "fn must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	return db.guard(ctx, op, opts, func(ctx context.Context) error {
		return wrapError(ctx, op, db.driver, fn(db.underlying.WithContext(ctx)))
	})
}

// IsTx implements [Handle.IsTx].
func (db *DB) IsTx() bool { return db.tx != nil }

// Dialect implements [Handle.Dialect].
func (db *DB) Dialect() Dialect { return db.driver.Dialect() }

// Underlying returns the connection pool's *gorm.DB, outside the circuit
// breaker, the query timeout and error translation.
//
// It exists for setup that is not a unit of work — schema migration, test
// arrangement — and for the dialect packages. Repositories use [Handle.Execute].
func (db *DB) Underlying() *gorm.DB { return db.underlying }

// guard runs fn under the per-call deadline and the circuit breaker, the two
// steps every operation shares.
//
// A breaker rejection surfaces as CodeUnavailable whatever error value the
// breaker implementation chose; an error fn returned keeps its own code.
func (db *DB) guard(ctx context.Context, op errors.Op, opts options, fn func(context.Context) error) error {
	if opts.withQueryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.withQueryTimeout)
		defer cancel()
	}

	if opts.withCircuitBreaker == nil {
		return fn(ctx)
	}

	ran := false
	err := opts.withCircuitBreaker.Execute(ctx, func() error {
		ran = true
		return fn(ctx)
	})
	if err == nil {
		return nil
	}
	if !ran {
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable),
			errors.WithMessage("circuit breaker open"))
	}
	return errors.Wrap(ctx, op, err)
}
