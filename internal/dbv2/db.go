package dbv2

import (
	"context"
	"reflect"
	"strings"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/agile-crypto/citius-server/internal/errors"
)

const unknownDBType = "unknown"

// DBName is the type of database used (eg. Postgres, MySQL, SQLite).
// It is used to select dialect-specific behaviour.
type DBName int

const (
	DBNameUnknown  DBName = iota
	DBNamePostgres        // PostgreSQL
	DBNameSQLite          // SQLite
)

var DBTypeStrings = map[DBName]string{
	DBNameUnknown:  unknownDBType,
	DBNamePostgres: postgres.Dialector{}.Name(),
	DBNameSQLite:   sqlite.Dialector{}.Name(),
}

var DBTypeValues = func() map[string]DBName {
	m := make(map[string]DBName, len(DBTypeStrings))
	for k, v := range DBTypeStrings {
		m[v] = k
	}
	return m
}()

// String returns the string representation of the DBName, or "unknown" if the name is not recognized.
func (dbType DBName) String() string {
	if s, ok := DBTypeStrings[dbType]; ok {
		return s
	}
	return unknownDBType
}

// ReadDBName returns the DBName corresponding to the given string, or DBNameUnknown if the string is not recognized.
func ReadDBName(s string) DBName {
	if dbType, ok := DBTypeValues[s]; ok {
		return dbType
	}
	return DBNameUnknown
}

// DB is the plain GORM-backed implementation of [ReadWriter].
//
// It holds no mutex and offers no connection replacement: use [SwapSafeDB] when a
// long-lived service must swap the underlying handle without racing concurrent
// operations. Use *DB directly in tests and single-node services, where the
// locking cost of SwapSafeDB buys nothing.
//
// A DB is safe for concurrent use to the extent that the underlying *gorm.DB is;
// what it does not tolerate is the handle being replaced underneath it.
type DB struct {
	// underlying GORM handle
	underlying *gorm.DB
	// the database dialector name
	dbName DBName
	// resolved once at construction and immutable after
	opts options
}

var _ ReadWriter = (*DB)(nil)

// Open opens a database connection and returns a ready [DB].
// If dbName is [DBNamePostgres], the url must be a valid PostgreSQL connection string.
// If dbName is [DBNameSQLite], the url must be a valid SQLite file DSN.
//
// It behaves as [New] but constructs the dialector from the dbName and url rather than accepting one from the caller.
//
// Available options:
//   - [WithReadReplicas]       — register read-replica dialectors for SELECT routing.
//   - [WithMaxOpenConns]       — cap total pooled connections.
//   - [WithMaxIdleConns]       — cap retained idle connections.
//   - [WithConnMaxLifetime]    — recycle connections periodically.
//   - [WithCircuitBreaker]     — fail fast when the database is degraded.
//   - [WithSlowQueryThreshold] — Warn-level logging above this duration.
//   - [WithDebug]              — verbose per-statement logging.
//   - [WithQueryTimeout]       — default per-statement deadline.
//   - [WithOplogWrapper]       — AEAD wrapper for audit payloads (required for audit writes).
//   - [WithOplogKeyID]         — default wrapping key id for audit payloads.
func Open(ctx context.Context, dbName DBName, url string, opt ...Option) (*DB, error) {
	const op = "dbv2.Open"
	switch dbName {
	case DBNamePostgres:
		dialector := postgres.New(postgres.Config{
			DSN: url,
		})
		return New(ctx, dialector, opt...)
	case DBNameSQLite:
		dialector := sqlite.New(sqlite.Config{
			DSN: url,
		})
		return New(ctx, dialector, opt...)
	default:
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "unsupported database name")
	}
}

// New opens a database connection and returns a ready [DB].
//
// It applies opt, configures the connection pool, registers the read-replica
// resolver when [WithReadReplicas] is given, installs the slog-backed GORM
// logger, and confirms connectivity with [DB.Ping] before returning — so a
// non-nil DB is always a live one.
//
// dialector keeps the layer driver-agnostic (eg. PostgreSQL is the deployment target
// and SQLite is used in tests, but neither driver is imported here). Capabilities
// the active dialect cannot provide fail with CodeNotImplemented at call time
// rather than degrading silently.
//
// Available options:
//   - [WithReadReplicas]       — register read-replica dialectors for SELECT routing.
//   - [WithMaxOpenConns]       — cap total pooled connections.
//   - [WithMaxIdleConns]       — cap retained idle connections.
//   - [WithConnMaxLifetime]    — recycle connections periodically.
//   - [WithCircuitBreaker]     — fail fast when the database is degraded.
//   - [WithSlowQueryThreshold] — Warn-level logging above this duration.
//   - [WithDebug]              — verbose per-statement logging.
//   - [WithQueryTimeout]       — default per-statement deadline.
//   - [WithOplogWrapper]       — AEAD wrapper for audit payloads (required for audit writes).
//   - [WithOplogKeyID]         — default wrapping key id for audit payloads.
func New(ctx context.Context, dialector gorm.Dialector, opt ...Option) (*DB, error) {
	const op = "dbv2.New"

	if dialector == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "dialector must not be nil")
	}

	dbName := ReadDBName(dialector.Name())
	if dbName == DBNameUnknown {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
			"unsupported dialector name %q", dialector.Name())
	}

	opts := getOpts(opt...)

	// Read-replica routing needs gorm.io/plugin/dbresolver, which is not a
	// dependency of this module yet. Refusing here is deliberate: silently
	// ignoring the option would leave the caller believing reads are offloaded
	// when every one of them is still hitting the primary.
	if len(opts.withReadReplicas) > 0 {
		return nil, errors.New(ctx, op, errors.CodeNotImplemented,
			"read replicas not supported yet")
	}

	gormDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: newGORMLogger(opts.withSlowQueryThreshold, opts.withDebug),

		// One UTC clock for the whole layer. GORM stamps autoCreateTime and
		// autoUpdateTime from NowFunc, so pinning it here keeps those columns
		// consistent with [DB.Now] and free of local-zone drift.
		NowFunc: func() time.Time { return time.Now().UTC() },

		// Let the dialector fold driver-specific unique and foreign-key codes
		// onto gorm.ErrDuplicatedKey / gorm.ErrForeignKeyViolated, which is what
		// lets classifyDriverError produce CodeAlreadyExists without importing
		// the driver.
		TranslateError: true,
		// By default, nested transactions are disabled to avoid the overhead of savepoints cause by
		// default transactions on CREATE, UPDATE, and DELETE. Overriden per-call when [WithSavepoint] is used.
		DisableNestedTransaction: true,
	})
	if err != nil {
		return nil, wrapErrorIfNotNil(ctx, op, err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, wrapErrorIfNotNil(ctx, op, err)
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

	db := newDB(gormDB, dbName, opts)

	// A handle is only returned once it has answered a round-trip, so a caller
	// can never hold a *DB that was never live.
	if err := db.Ping(ctx); err != nil {
		_ = db.Close()
		return nil, errors.Wrap(ctx, op, err)
	}

	return db, nil
}

// newDB wraps an existing GORM handle without opening a connection or touching
// pool configuration.
//
// It is the constructor used for transaction-scoped handles — a shallow copy of
// the receiver with the transaction's *gorm.DB — and by tests that need a handle
// over a connection they opened themselves.
func newDB(gormDB *gorm.DB, dbName DBName, opts options) *DB {
	return &DB{underlying: gormDB, dbName: dbName, opts: opts}
}

// Escape calls fn with the raw *gorm.DB.
//
// It is the deliberate, single leak point for GORM features the interfaces do not
// expose (Joins, Preload, hand-built subqueries). Confining the leak to one
// greppable method is what keeps [Reader] and [Writer] mockable, and what makes
// every use reviewable: a recurring Escape call site is a standing request for a
// first-class option.
//
// Repository layer only — never the service layer. On a bare *DB no lock is
// taken; [SwapSafeDB.Escape] holds a read lock for the duration of fn.
//
// Available options:
//   - Any option; they are resolved and passed through to fn, which decides what
//     to honour.
func (db *DB) Escape(ctx context.Context, fn func(*gorm.DB, ...Option) error, opt ...Option) error {
	const op = "dbv2.(DB).Escape"

	if fn == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "fn must not be nil")
	}

	// The options are handed over unresolved: fn receives the raw handle and
	// decides for itself which of them mean anything to the statement it builds.
	if err := fn(db.underlying, opt...); err != nil {
		return errors.Wrap(ctx, op, err)
	}
	return nil
}

// Ping verifies that the database connection is alive by issuing a round-trip,
// not merely by inspecting pool state — a health check that does not exercise
// real work cannot detect a gray failure.
//
// When a [CircuitBreaker] is configured and open, Ping returns CodeUnavailable
// immediately without contacting the database.
//
// Available options:
//   - [WithQueryTimeout] — bound the round-trip.
func (db *DB) Ping(ctx context.Context, opt ...Option) error {
	const op = "dbv2.(DB).Ping"

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		sqlDB, err := db.underlying.DB()
		if err != nil {
			return wrapErrorIfNotNil(ctx, op, err)
		}
		return wrapErrorIfNotNil(ctx, op, sqlDB.PingContext(ctx))
	})
}

// Close closes the underlying sql.DB, releasing all pooled connections (see sql.DB doc)
//
// Available options:
//   - None.
func (db *DB) Close() error {
	const op = "dbv2.(DB).Close"
	ctx := context.Background()

	sqlDB, err := db.underlying.DB()
	if err != nil {
		return wrapErrorIfNotNil(ctx, op, err)
	}
	return wrapErrorIfNotNil(ctx, op, sqlDB.Close())
}

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------

// execute runs fn under the per-call statement deadline and the circuit breaker,
// which together form steps that every operation shares.
//
// When the breaker rejects the call it must surface as CodeUnavailable whatever
// error value the breaker implementation chose. Tracking whether fn actually ran
// is what distinguishes "the circuit is open" from "the operation itself failed",
// without this layer having to make assumptions about the breaker's error type.
func (db *DB) execute(ctx context.Context, op errors.Op, opts options, fn func(context.Context) error) error {
	if opts.withQueryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.withQueryTimeout)
		defer cancel()
	}

	if opts.withCircuitBreaker == nil {
		return fn(ctx)
	}

	err := opts.withCircuitBreaker.Execute(ctx, func() error {
		return fn(ctx)
	})
	if err != nil {
		return errors.Wrap(ctx, op, err)
	}
	return nil
}

// readSession builds the GORM session shared by every read: context propagation,
// the table override, the extra predicate and the row-locking clause. If [WithQueryTimeout] is set,
// the context is replaced with a timeout-bound one for the duration of the statement.
//
// Options that shape the result set ([WithLimit], [WithOrder]) are applied by the
// methods that document them, not here.
func (db *DB) readSession(ctx context.Context, opts options) *gorm.DB {
	var tx *gorm.DB
	if opts.withQueryTimeout > 0 {
		ctx0, cancel := context.WithTimeout(ctx, opts.withQueryTimeout)
		defer cancel()
		tx = db.underlying.WithContext(ctx0)
	} else {
		tx = db.underlying.WithContext(ctx)
	}

	if opts.withTableName != "" {
		tx = tx.Table(opts.withTableName)
	}
	if opts.withWhereClause != "" {
		tx = tx.Where(opts.withWhereClause, opts.withWhereArgs...)
	}
	if locking, ok := lockingClause(opts.withLockForUpdate); ok {
		tx = tx.Clauses(locking)
	}
	return tx
}

// lockingClause maps a [LockMode] onto the GORM locking clause, reporting false
// for [LockNone] so the caller can skip the clause entirely.
func lockingClause(mode LockMode) (clause.Locking, bool) {
	switch mode {
	case LockForUpdate:
		return clause.Locking{Strength: "UPDATE"}, true
	case LockForUpdateSkipLocked:
		return clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}, true
	case LockForUpdateNoWait:
		return clause.Locking{Strength: "UPDATE", Options: "NOWAIT"}, true
	case LockForShare:
		return clause.Locking{Strength: "SHARE"}, true
	default:
		return clause.Locking{}, false
	}
}

// checkLockingSupport rejects [WithLockForUpdate] on a dialect that cannot
// express row-level locking, rather than letting the statement fail later with a
// syntax error that reads like a bug in the caller's SQL.
//
// SQLite is the case that matters here: it has no FOR UPDATE at all, serializing
// writers with a database-level lock instead, so a silently-dropped clause would
// leave a caller believing rows were locked when nothing was.
func (db *DB) checkLockingSupport(ctx context.Context, op errors.Op, opts options) error {
	if opts.withLockForUpdate == LockNone {
		return nil
	}
	switch db.dbName {
	case DBNamePostgres:
		return nil
	default:
		return errors.New(ctx, op, errors.CodeNotImplemented,
			"row locking is not supported by dialect %q", db.underlying.Dialector.Name())
	}
}

// requireStatement rejects an empty raw statement, which GORM would otherwise
// send to the driver as-is.
func requireStatement(ctx context.Context, op errors.Op, sql string) error {
	if strings.TrimSpace(sql) == "" {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "sql must not be empty")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

// LookupByID implements [Reader.LookupByID]: it populates dest from the row with
// the given primary key, returning CodeNotFound when no row matches. The primary
// key ID must be a string. If the primary key is a uint, then giving fmt.Sprintf("%d", id)
// works.
//
// The primary-key column is resolved from the model's GORM schema rather than
// assumed, so a model keyed on something other than "id" works unchanged, and a
// model with no primary key fails with CodeInvalidArgument instead of building a
// nonsensical predicate.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an extra WHERE predicate to the lookup.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupByID(ctx context.Context, dest any, id string, opt ...Option) error {
	const op = "dbv2.(DB).LookupByID"
	if id == "" {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "id must not be empty")
	}

	opts := getOptsFrom(db.opts, opt...)
	if opts.withLockForUpdate != LockNone {
		if err := db.checkLockingSupport(ctx, op, opts); err != nil {
			return err
		}
	}

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.readSession(ctx, opts).
			Model(dest).
			Where(clause.Eq{Column: clause.PrimaryColumn, Value: id}).
			Take(dest)

		return wrapErrorIfNotNil(ctx, op, tx.Error)
	})
}

// LookupWhere implements [Reader.LookupWhere]: it populates dest from the single
// row matching where/args, returning CodeNotFound when none matches and
// CodeMultipleRecords when more than one does.
//
// Two rows are fetched rather than one, because a LIMIT 1 would silently return
// the first of several matches and hide exactly the ambiguity this method exists
// to report.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an additional WHERE predicate.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).LookupWhere"

	opts := getOptsFrom(db.opts, opt...)
	if opts.withLockForUpdate != LockNone {
		if err := db.checkLockingSupport(ctx, op, opts); err != nil {
			return err
		}
	}

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.readSession(ctx, opts)
		if where != "" {
			tx = tx.Where(where, args...)
		}

		target := reflect.ValueOf(dest).Elem()
		batch := reflect.New(reflect.SliceOf(target.Type()))

		if err := tx.Limit(2).Find(batch.Interface()).Error; err != nil {
			return wrapErrorIfNotNil(ctx, op, err)
		}

		switch rows := batch.Elem(); rows.Len() {
		case 0:
			return errors.New(ctx, op, errors.CodeNotFound, "no row matches the predicate")
		case 1:
			target.Set(rows.Index(0))
			return nil
		default:
			return errors.New(ctx, op, errors.CodeMultipleRecords,
				"the predicate matched more than one row")
		}
	})
}

// FindWhere implements [Reader.FindWhere]: it populates the slice dest with
// every row matching where/args. An empty result is not an error.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an additional WHERE predicate.
//   - [WithLimit]         — bound the number of rows returned.
//   - [WithOrder]         — impose a deterministic ordering.
//   - [WithLockForUpdate] — take row locks (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) FindWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).FindWhere"

	opts := getOptsFrom(db.opts, opt...)
	if opts.withLockForUpdate != LockNone {
		if err := db.checkLockingSupport(ctx, op, opts); err != nil {
			return err
		}
	}

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.readSession(ctx, opts)
		if where != "" {
			tx = tx.Where(where, args...)
		}
		if opts.withLimit > 0 {
			tx = tx.Limit(opts.withLimit)
		}
		if opts.withOrder != "" {
			tx = tx.Order(opts.withOrder)
		}
		tx = tx.Find(dest)
		return wrapErrorIfNotNil(ctx, op, tx.Error)
	})
}

// Query implements [Reader.Query]: a parameterized raw SELECT scanned into dest.
//
// Result-shaping options are not applied: the statement is the caller's, and
// silently appending a WHERE or LIMIT to hand-written SQL would change its
// meaning in ways the caller cannot see.
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (db *DB) Query(ctx context.Context, dest any, sql string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).Query"

	if err := requireStatement(ctx, op, sql); err != nil {
		return err
	}

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.underlying.WithContext(ctx).
			Raw(sql, args...).
			Scan(dest)
		return wrapErrorIfNotNil(ctx, op, tx.Error)
	})
}

// ScanRows implements [Reader.ScanRows]: a parameterized raw SELECT streamed to
// fn one row at a time. The layer closes the cursor when fn returns.
//
// The cursor handed to fn is the driver's own, which already satisfies [Rows];
// no copy of the result set is made, which is the point of streaming.
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (db *DB) ScanRows(ctx context.Context, sql string, args []any, fn func(Rows) error, opt ...Option) error {
	const op = "dbv2.(DB).ScanRows"

	if fn == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "fn must not be nil")
	}
	if err := requireStatement(ctx, op, sql); err != nil {
		return err
	}

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		rows, err := db.underlying.WithContext(ctx).Raw(sql, args...).Rows()
		if err != nil {
			return wrapErrorIfNotNil(ctx, op, err)
		}
		defer func() { _ = rows.Close() }()

		if err := fn(rows); err != nil {
			return errors.Wrap(ctx, op, err)
		}

		// An error that ends iteration is reported by Err, not by Next: a
		// callback that simply loops until Next is false would otherwise treat a
		// truncated result set as a complete one.
		return wrapErrorIfNotNil(ctx, op, rows.Err())
	})
}

// IsTx implements [Reader.IsTx]: it reports whether this handle is scoped to an
// open transaction.
//
// The signal is the statement's connection pool: GORM replaces it with the
// driver transaction on Begin, and only a transaction can commit or roll back.
//
// Available options:
//   - None.
func (db *DB) IsTx() bool {
	if db.underlying == nil || db.underlying.Statement == nil {
		return false
	}
	_, ok := db.underlying.Statement.ConnPool.(gorm.TxCommitter)
	return ok
}

// Now implements [Reader.Now]: the enclosing transaction's timestamp, or the
// current statement time outside a transaction.
//
// UTC is returned to match the NowFunc [Open] installs, so a value read here and
// a column GORM stamps are on the same clock.
//
// Available options:
//   - None.
func (db *DB) Now(ctx context.Context) (time.Time, error) {
	const op = "dbv2.(DB).Now"
	switch db.dbName {
	case DBNameSQLite:
		const layoutSQLite = "2006-01-02 15:04:05"
		var nowStr string
		err := db.Query(ctx, &nowStr, "select current_timestamp", nil)
		if err != nil {
			return time.Time{}, wrapErrorIfNotNil(ctx, op, err)
		}
		now, err := time.ParseInLocation(layoutSQLite, nowStr, time.UTC)
		return now.UTC(), wrapErrorIfNotNil(ctx, op, err)
	case DBNamePostgres:
		var now time.Time
		err := db.Query(ctx, &now, "select current_timestamp", nil)
		return now.UTC(), wrapErrorIfNotNil(ctx, op, err)
	default:
		return time.Time{}, errors.New(ctx, op, errors.CodeNotImplemented,
			"current timestamp query is not implemented for dialect %q", db.underlying.Dialector.Name())
	}
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

// Create implements [Writer.Create]: it inserts value, running the hooks and
// validation of the write execution order documented on [Writer].
//
// Returns CodeAlreadyExists on a unique-constraint violation unless
// [WithOnConflict] absorbs it.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithBeforeWrite]        — hook run before the INSERT; aborts on error.
//   - [WithAfterWrite]         — hook run after the INSERT, in the same transaction.
//   - [WithVetForWrite]        — caller-supplied validation.
//   - [WithSkipVetForWrite]    — bypass both validation paths.
//   - [WithOnConflict]         — make the insert idempotent.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every UPDATE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Create(ctx context.Context, value any, opt ...Option) error {
	const op = "dbv2.(DB).Create"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// Update implements [Writer.Update]: it writes value back by primary key.
//
// Returns CodeStaleVersion when [WithVersion] is supplied and the statement
// affects zero rows, and CodeNotFound when it affects zero rows without
// [WithVersion]. The code depends on whether a version guard was requested, not
// on whether the row exists.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithFieldMasks]         — write exactly the named columns.
//   - [WithNullPaths]          — set the named columns to NULL.
//   - [WithVersion]            — compare-and-swap on a version column.
//   - [WithVersionColumn]      — name that column (default "version").
//   - [WithWhereClause]        — add an arbitrary guard predicate.
//   - [WithBeforeWrite]        — hook run before the UPDATE; aborts on error.
//   - [WithAfterWrite]         — hook run after the UPDATE, in the same transaction.
//   - [WithVetForWrite]        — caller-supplied validation.
//   - [WithSkipVetForWrite]    — bypass both validation paths.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every UPDATE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Update(ctx context.Context, value any, opt ...Option) error {
	const op = "dbv2.(DB).Update"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// Delete implements [Writer.Delete]: it removes the row identified by value's
// primary key.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithVersion]            — compare-and-swap on a version column.
//   - [WithVersionColumn]      — name that column (default "version").
//   - [WithWhereClause]        — add an arbitrary guard predicate.
//   - [WithBeforeWrite]        — hook run before the DELETE; aborts on error.
//   - [WithAfterWrite]         — hook run after the DELETE, in the same transaction.
//   - [WithVetForWrite]        — caller-supplied validation.
//   - [WithSkipVetForWrite]    — bypass both validation paths.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every UPDATE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Delete(ctx context.Context, value any, opt ...Option) error {
	const op = "dbv2.(DB).Delete"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// DeleteWhere implements [Writer.DeleteWhere]: a bulk delete of every row
// matching where/args. Zero rows deleted is not an error.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithReturnRowsAffected] — expose the number of rows deleted.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).DeleteWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// Exec implements [Writer.Exec]: a parameterized raw DML statement.
//
// Available options:
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithQueryTimeout]       — per-call statement deadline.
func (db *DB) Exec(ctx context.Context, sql string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).Exec"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// DoTx implements [Writer.DoTx]: it runs handler as one atomic unit of work,
// retrying transient conflicts per the caller's policy.
//
// On a handle that is already transaction-scoped the outer transaction is joined
// unless [WithSavepoint] is given; see that option for the full semantics.
//
// Available options:
//   - [WithRetryLimit]   — maximum retry attempts (default 3).
//   - [WithBackoff]      — delay curve between attempts.
//   - [WithRetryable]    — replace the default retry classifier.
//   - [WithTxIsolation]  — set the isolation level before the first statement.
//   - [WithReadOnly]     — mark the transaction read-only.
//   - [WithSavepoint]    — nest via SAVEPOINT instead of joining the outer tx.
//   - [WithQueryTimeout] — statement deadline for the transaction's statements.
func (db *DB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error {
	const op = "dbv2.(DB).DoTx"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// runInTx begins a transaction, builds a transaction-scoped *DB with [newDB],
// passes it to handler as both Reader and Writer, and commits or rolls back on
// the handler's return.
//
// It performs exactly one attempt; the retry loop belongs to [DB.DoTx].
func (db *DB) runInTx(ctx context.Context, handler TxHandler, opts options) error {
	const op = "dbv2.(DB).runInTx"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 1: not implemented")
}

// AdvisoryLock implements [Writer.AdvisoryLock]: it blocks until the advisory
// lock on key is granted or ctx expires.
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (db *DB) AdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, error) {
	const op = "dbv2.(DB).AdvisoryLock"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 5: not implemented")
}

// TryAdvisoryLock implements [Writer.TryAdvisoryLock]: a non-blocking acquisition
// attempt. unlock is nil when the lock was not granted.
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (db *DB) TryAdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, bool, error) {
	const op = "dbv2.(DB).TryAdvisoryLock"
	return nil, false, errors.New(ctx, op, errors.CodeNotImplemented, "phase 5: not implemented")
}
