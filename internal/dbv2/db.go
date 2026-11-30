package dbv2

import (
	"context"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

const unknownDBType = "unknown"

// DBName is the database dialect in use. It selects dialect-specific behaviour
// (error vocabulary, isolation support, read-only enforcement).
type DBName int

const (
	DBNameUnknown  DBName = iota
	DBNamePostgres        // PostgreSQL
	DBNameSQLite          // SQLite
)

var DBNameStrings = map[DBName]string{
	DBNameUnknown:  unknownDBType,
	DBNamePostgres: postgres.Dialector{}.Name(),
	DBNameSQLite:   sqlite.Dialector{}.Name(),
}

var DBNameValues = func() map[string]DBName {
	m := make(map[string]DBName, len(DBNameStrings))
	for k, v := range DBNameStrings {
		m[v] = k
	}
	return m
}()

// String returns the dialect name, or "unknown" if the name is not recognized.
func (dbType DBName) String() string {
	if s, ok := DBNameStrings[dbType]; ok {
		return s
	}
	return unknownDBType
}

// ReadDBName returns the DBName for a GORM dialector name, or DBNameUnknown.
func ReadDBName(s string) DBName {
	if dbType, ok := DBNameValues[s]; ok {
		return dbType
	}
	return DBNameUnknown
}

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
	// dbName is the active dialect.
	dbName DBName
	// opts is resolved once at construction and immutable after.
	opts options
	// tx is non-nil exactly on a transaction-scoped handle.
	tx *txConfig
}

// Open opens a database connection and returns a ready [DB].
//
// If dbName is [DBNamePostgres], dsn must be a PostgreSQL connection string. If
// dbName is [DBNameSQLite], dsn must be a SQLite file DSN.
//
// It behaves as [New] but builds the dialector from dbName and dsn.
//
// Available options:
//   - [WithMaxOpenConns], [WithMaxIdleConns], [WithConnMaxLifetime] — pool.
//   - [WithCircuitBreaker]     — fail fast when the database is degraded.
//   - [WithLogger]             — slog logger for GORM's logs.
//   - [WithSlowQueryThreshold] — Warn-level logging above this duration.
//   - [WithDebug]              — verbose per-statement logging.
//   - [WithQueryTimeout]       — default per-call deadline.
func Open(ctx context.Context, dbName DBName, dsn string, opt ...Option) (*DB, error) {
	const op errors.Op = "dbv2.Open"
	switch dbName {
	case DBNamePostgres:
		return New(ctx, postgres.New(postgres.Config{DSN: dsn}), opt...)
	case DBNameSQLite:
		return New(ctx, sqlite.New(sqlite.Config{DSN: dsn}), opt...)
	default:
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "unsupported database name")
	}
}

// New opens a database connection over dialector and returns a ready [DB].
//
// It configures GORM (UTC clock, error translation, the slog logger), the
// connection pool, and confirms connectivity with [DB.Ping] before returning, so
// a non-nil DB is always a live one.
//
// Available options: as [Open].
func New(ctx context.Context, dialector gorm.Dialector, opt ...Option) (*DB, error) {
	const op errors.Op = "dbv2.New"

	if dialector == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "dialector must not be nil")
	}
	dbName := ReadDBName(dialector.Name())
	if dbName == DBNameUnknown {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
			"unsupported dialector name %q", dialector.Name())
	}

	opts := getOpts(opt...)

	gormDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: newGORMLogger(opts.withLogger, opts.withSlowQueryThreshold, opts.withDebug),

		// One UTC clock for the whole layer: [DB.Now] and the transaction start
		// time both read it.
		NowFunc: func() time.Time { return time.Now().UTC() },

		// Let the dialector fold driver-specific unique and foreign-key codes
		// onto gorm.ErrDuplicatedKey / gorm.ErrForeignKeyViolated, which
		// classifyDriverError reads without importing the driver.
		TranslateError: true,

		// DisableNestedTransaction is deliberately left at its default (false):
		// it is what lets GORM emit the SAVEPOINT of WithNestedTransaction, and
		// once enabled it cannot be turned off per call.
	})
	if err != nil {
		return nil, wrapErrorIfNotNil(ctx, op, dbName, err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, wrapErrorIfNotNil(ctx, op, dbName, err)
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

	db := newDB(gormDB, dbName, opts, nil)

	if err := db.Ping(ctx); err != nil {
		_ = db.Close()
		return nil, errors.Wrap(ctx, op, err)
	}
	return db, nil
}

// newDB wraps an existing GORM handle without opening a connection or touching
// pool configuration. It is the constructor of transaction-scoped handles.
func newDB(gormDB *gorm.DB, dbName DBName, opts options, tx *txConfig) *DB {
	return &DB{underlying: gormDB, dbName: dbName, opts: opts, tx: tx}
}

// Ping verifies that the database is reachable with a real round trip, under the
// circuit breaker.
//
// Available options:
//   - [WithQueryTimeout] — bound the round trip.
func (db *DB) Ping(ctx context.Context, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Ping"

	opts := getOptsFrom(db.opts, opt...)
	return db.guard(ctx, op, opts, func(ctx context.Context) error {
		sqlDB, err := db.underlying.DB()
		if err != nil {
			return wrapErrorIfNotNil(ctx, op, db.dbName, err)
		}
		return wrapErrorIfNotNil(ctx, op, db.dbName, sqlDB.PingContext(ctx))
	})
}

// Close releases all pooled connections.
func (db *DB) Close() error {
	const op errors.Op = "dbv2.(DB).Close"
	ctx := context.Background()

	sqlDB, err := db.underlying.DB()
	if err != nil {
		return wrapErrorIfNotNil(ctx, op, db.dbName, err)
	}
	return wrapErrorIfNotNil(ctx, op, db.dbName, sqlDB.Close())
}

// Execute implements [Handle.Execute].
func (db *DB) Execute(ctx context.Context, fn func(tx *gorm.DB) error, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Execute"

	if fn == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "fn must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	return db.guard(ctx, op, opts, func(ctx context.Context) error {
		return wrapErrorIfNotNil(ctx, op, db.dbName, fn(db.underlying.WithContext(ctx)))
	})
}

// IsTx implements [Handle.IsTx].
func (db *DB) IsTx() bool { return db.tx != nil }

// Dialect implements [Handle.Dialect].
func (db *DB) Dialect() DBName { return db.dbName }

// Now implements [Handle.Now]: the transaction's start time on a
// transaction-scoped handle, the current time otherwise. Both are UTC and come
// from the process clock.
func (db *DB) Now(ctx context.Context) (time.Time, error) {
	const op errors.Op = "dbv2.(DB).Now"
	if db.tx == nil {
		return db.underlying.NowFunc(), nil
	}
	// runInTx sets the start time before the handler runs, so a
	// transaction-scoped handle without one is a bug in this package.
	if db.tx.txStartTime.IsZero() {
		return time.Time{}, errors.New(ctx, op, errors.CodeInternal, "transaction has no start time")
	}
	return db.tx.txStartTime, nil
}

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
