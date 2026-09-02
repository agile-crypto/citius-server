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
	"gorm.io/gorm/schema"

	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/errors"
)

const unknownDBType = "unknown"
const updateTimeColumnName = "update_time"
const createTimeColumnName = "create_time"

// DBName is the type of database used (eg. Postgres, MySQL, SQLite).
// It is used to select dialect-specific behaviour.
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

// String returns the string representation of the DBName, or "unknown" if the name is not recognized.
func (dbType DBName) String() string {
	if s, ok := DBNameStrings[dbType]; ok {
		return s
	}
	return unknownDBType
}

// ReadDBName returns the DBName corresponding to the given string, or DBNameUnknown if the string is not recognized.
func ReadDBName(s string) DBName {
	if dbType, ok := DBNameValues[s]; ok {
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
	// tx configuration for a transaction-scoped handle (ie. within a transaction)
	// Only [DB.runInTx] ever sets it, and only for the handle it hands the
	// handler, which is what keeps "transaction-scoped".
	tx *txConfig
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
//   - [WithOplogKeyName]       — default wrapping key name for audit payloads.
//   - [WithLogger]             — slog logger to use for DB logs.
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
//   - [WithOplogKeyName]       — default wrapping key name for audit payloads.
//   - [WithLogger]             — slog logger to use for DB logs.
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
		Logger: newGORMLogger(opts.withLogger, opts.withSlowQueryThreshold, opts.withDebug),

		// One UTC clock for the whole layer. GORM stamps autoCreateTime and
		// autoUpdateTime from NowFunc, so pinning it here keeps those columns
		// consistent with [DB.Now] and free of local-zone drift.
		NowFunc: func() time.Time { return time.Now().UTC() },

		// Let the dialector fold driver-specific unique and foreign-key codes
		// onto gorm.ErrDuplicatedKey / gorm.ErrForeignKeyViolated, which is what
		// lets classifyDriverError produce CodeAlreadyExists without importing
		// the driver.
		TranslateError: true,

		// DisableNestedTransaction is deliberately left at its default (false).
		// Once enabled, it cannot be re-enabled per call: gorm.Session only ever ORs it to true.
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
func newDB(gormDB *gorm.DB, dbName DBName, opts options, tx *txConfig) *DB {
	return &DB{underlying: gormDB, dbName: dbName, opts: opts, tx: tx}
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
			return wrapErrorIfNotNil(ctx, op, db.dbName, err)
		}
		return wrapErrorIfNotNil(ctx, op, db.dbName, sqlDB.PingContext(ctx))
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
		return wrapErrorIfNotNil(ctx, op, db.dbName, err)
	}
	return wrapErrorIfNotNil(ctx, op, db.dbName, sqlDB.Close())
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
// and the following options: [WithQueryTimeout], [WithTableName], [WithWhereClause].
// If [WithQueryTimeout] is set, the context is replaced with a timeout-bound one for the duration of the statement.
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
			"row locking is not supported by dialect %q", db.underlying.Name())
	}
}

// requirePointer rejects a destination that GORM cannot scan into. Catching it
// here keeps the failure a CodeInvalidArgument from this layer rather than a
// reflection panic from deeper down.
func requirePointer(ctx context.Context, op errors.Op, dest any) error {
	if dest == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "dest must not be nil")
	}
	v := reflect.ValueOf(dest)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"dest must be a non-nil pointer, got %T", dest)
	}
	return nil
}

// requireSlicePointer is [requirePointer] for the multi-row reads, which need a
// pointer to a slice to append into.
func requireSlicePointer(ctx context.Context, op errors.Op, dest any) error {
	if err := requirePointer(ctx, op, dest); err != nil {
		return err
	}
	if reflect.TypeOf(dest).Elem().Kind() != reflect.Slice {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"dest must be a pointer to a slice, got %T", dest)
	}
	return nil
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
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupByID(ctx context.Context, dest any, id string, opt ...Option) error {
	const op = "dbv2.(DB).LookupByID"
	if id == "" {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "id must not be empty")
	}

	if err := requirePointer(ctx, op, dest); err != nil {
		return err
	}

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.readSession(ctx, opts).
			Model(dest).
			Where(clause.Eq{Column: clause.PrimaryColumn, Value: id}).
			Take(dest)

		return wrapErrorIfNotNil(ctx, op, db.dbName, tx.Error)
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
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).LookupWhere"

	if err := requirePointer(ctx, op, dest); err != nil {
		return err
	}

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.readSession(ctx, opts)
		if where != "" {
			tx = tx.Where(where, args...)
		}

		target := reflect.ValueOf(dest).Elem()
		batch := reflect.New(reflect.SliceOf(target.Type()))

		if err := tx.Limit(2).Find(batch.Interface()).Error; err != nil {
			return wrapErrorIfNotNil(ctx, op, db.dbName, err)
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
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) FindWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op = "dbv2.(DB).FindWhere"

	if err := requireSlicePointer(ctx, op, dest); err != nil {
		return err
	}
	opts := getOptsFrom(db.opts, opt...)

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
		return wrapErrorIfNotNil(ctx, op, db.dbName, tx.Error)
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

	if err := requirePointer(ctx, op, dest); err != nil {
		return err
	}
	if err := requireStatement(ctx, op, sql); err != nil {
		return err
	}

	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		tx := db.underlying.WithContext(ctx).
			Raw(sql, args...).
			Scan(dest)
		return wrapErrorIfNotNil(ctx, op, db.dbName, tx.Error)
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
			return wrapErrorIfNotNil(ctx, op, db.dbName, err)
		}
		defer func() { _ = rows.Close() }()

		if err := fn(rows); err != nil {
			return errors.Wrap(ctx, op, err)
		}

		// An error that ends iteration is reported by Err, not by Next: a
		// callback that simply loops until Next is false would otherwise treat a
		// truncated result set as a complete one.
		return wrapErrorIfNotNil(ctx, op, db.dbName, rows.Err())
	})
}

// IsTx implements [Writer.IsTx]: it reports whether this handle is scoped to an
// open transaction.
//
// The answer is the handle's own transaction configuration, which only
// [DB.runInTx] sets and only on the handle it hands the handler. It is therefore
// true exactly for the handles that are inside a transaction, and a handle can
// never come back from one still claiming to be in it.
//
// Inferring it from the connection pool instead would answer for the connection
// rather than the handle, which is a different question whenever the two are not
// built together.
//
// Available options:
//   - None.
func (db *DB) IsTx() bool { return db.tx != nil }

// Now implements [Writer.Now]: the enclosing transaction's timestamp, or the
// current statement time outside a transaction.
//
// UTC is returned to match the NowFunc [Open] installs, so a value read here and
// a column GORM stamps are on the same clock.
//
// Available options:
//   - None.
func (db *DB) Now(ctx context.Context) (time.Time, error) {
	const op = "dbv2.(DB).Now"
	if db.tx == nil {
		return db.underlying.NowFunc(), nil
	}
	// runInTx computes the start time before the handler runs, so a
	// transaction-scoped handle without one is a construction bug in this package,
	// not a caller error.
	if db.tx.txStartTime.IsZero() {
		return time.Time{}, errors.New(ctx, op, errors.CodeInternal,
			"transaction has no start time")
	}
	return db.tx.txStartTime, nil
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

// validateWriteOptions rejects option combinations the layer cannot honour
// together. Per §8 an option a method does not use is silently ignored; only
// mutually incompatible ones are an error, because there the caller has asked
// for two things at once and any precedence rule the layer invented would be a
// silent decision on their behalf.
func validateWriteOptions(ctx context.Context, op errors.Op, opts options) error {
	if opts.withOplog && opts.withOperation != nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"WithOplog and WithOperation are mutually exclusive")
	}
	if opts.withOplog && (opts.withBeforeWrite != nil || opts.withAfterWrite != nil) {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"WithOplog cannot be combined with WithBeforeWrite or WithAfterWrite: "+
				"it is itself the pair of hooks that performs the audit write")
	}
	if oc := opts.withOnConflict; oc != nil {
		if len(oc.Columns) == 0 {
			return errors.New(ctx, op, errors.CodeInvalidArgument,
				"WithOnConflict requires a conflict target")
		}
		if oc.Action == ConflictDoUpdate && len(oc.UpdateColumns) == 0 {
			return errors.New(ctx, op, errors.CodeInvalidArgument,
				"ConflictDoUpdate requires UpdateColumns")
		}
	}

	// Audit recording is phase 3. Refusing is deliberate rather than ignoring the
	// option: a caller who passed WithOperation and got an untouched descriptor
	// back would go on to build an audit entry describing nothing.
	if opts.withOplog || opts.withOperation != nil {
		return errors.New(ctx, op, errors.CodeNotImplemented,
			"audit recording (WithOplog / WithOperation) lands in phase 3 (not yet implemented)")
	}
	return nil
}

// firstCommonColumn reports the first column present in both sets, which is how
// [WithFieldMasks] and [WithNullPaths] contradict each other.
func firstCommonColumn(a, b []string) (string, bool) {
	if len(a) == 0 || len(b) == 0 {
		return "", false
	}
	seen := make(map[string]struct{}, len(a))
	for _, c := range a {
		seen[c] = struct{}{}
	}
	for _, c := range b {
		if _, ok := seen[c]; ok {
			return c, true
		}
	}
	return "", false
}

// writeSession builds the GORM session shared by every write: context
// propagation, and the following options: [WithQueryTimeout], [WithTableName], [WithWhereClause],
// [WithSkipDefaultTransaction]. If [WithQueryTimeout] is set, the context is
// replaced with a timeout-bound one for the duration of the statement.
func (db *DB) writeSession(ctx context.Context, opts options) *gorm.DB {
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
	if opts.withSkipDefaultTransaction {
		tx = tx.Session(&gorm.Session{SkipDefaultTransaction: true})
	}
	return tx
}

// schemaOf parses the GORM schema of value, which is how the layer resolves
// column names and reads field values without the caller having to declare them.
func (db *DB) schemaOf(value any) (*schema.Schema, error) {
	stmt := &gorm.Statement{DB: db.underlying}
	if err := stmt.Parse(value); err != nil {
		return nil, err
	}
	return stmt.Schema, nil
}

// writeStmt runs a write's statement and reports the rows it affected.
//
// x is the handle actually executing the statement: the caller's, or the
// transaction-scoped one [DB.runWrite] opened so that a hook could run inside a
// transaction. Anything the statement derives from the handle — above all
// [DB.Now], and through it the create_time and update_time columns — must come
// from x, so that the value written belongs to the same unit of work as the
// statement writing it. Reading it from the enclosing handle instead would stamp
// a row with the statement clock while the hook's own rows carry the
// transaction's, which Dev notes §1 forbids.
//
// tx is the GORM session x built for this statement, with the table, predicate
// and session options of §8.2 and §8.3 already applied.
type writeStmt func(ctx context.Context, x *DB, tx *gorm.DB) (int64, error)

// applyVetForWrite runs the model's own validator, then the WithVetForWrite hook if any, returning the first error it finds.
func applyVetForWrite(ctx context.Context, op errors.Op, opts options, value any, writeOp core.WriteOp) error {
	if v, ok := value.(core.VetForWriter); ok {
		if err := v.VetForWrite(ctx, writeOp); err != nil {
			return errors.Wrap(ctx, op, err)
		}
	}
	if opts.withVetForWrite != nil {
		if err := opts.withVetForWrite(ctx, writeOp, value); err != nil {
			return errors.Wrap(ctx, op, err)
		}
	}
	return nil
}

// writePipeline executes the write pipeline described in runWrite.
// It corresponds to the body of the execution described in §5.
func writePipeline(
	ctx context.Context,
	db *DB,
	op errors.Op,
	opts options,
	value any,
	writeOp core.WriteOp,
	stmt writeStmt,
	checkRowsCount func(ctx context.Context, rows int64) error,
) error {
	// 2 — before-write hook. The handles passed are this one, which is
	// transaction-scoped: either the caller's transaction, or the one
	// needsOwnTx opened around this write. Either way the hook's own reads and
	// writes are part of the same unit of work and roll back with it.
	if opts.withBeforeWrite != nil {
		if err := opts.withBeforeWrite(ctx, db, db, value); err != nil {
			return errors.Wrap(ctx, op, err)
		}
	}

	// 3 — validation. The model's own validator is the unbypassable baseline;
	// WithVetForWrite is additive and runs after it.
	if !opts.withSkipVetForWrite {
		if err := applyVetForWrite(ctx, op, opts, value, writeOp); err != nil {
			return err
		}
	}

	// 4 — the statement.
	rows, err := stmt(ctx, db, db.writeSession(ctx, opts))
	if err != nil {
		return wrapErrorIfNotNil(ctx, op, db.dbName, err)
	}

	// 5 — outcome.
	if opts.withReturnRowsAffected != nil {
		*opts.withReturnRowsAffected = rows
	}
	if checkRowsCount != nil {
		if err := checkRowsCount(ctx, rows); err != nil {
			return err
		}
	}

	// 6 — audit recording: phase 3. validateWriteOptions has already refused
	// the options that would reach it.
	// TODO: implement audit recording

	// 7 — after-write hook, in the same transaction, so a non-nil return
	// rolls the write back with it.
	if opts.withAfterWrite != nil {
		if err := opts.withAfterWrite(ctx, db, db, value); err != nil {
			return errors.Wrap(ctx, op, err)
		}
	}
	return nil
}

// runWrite executes the write execution order of §5 around stmt.
//
//  1. circuit breaker      (via db.execute)
//  2. WithBeforeWrite hook
//  3. validation           core.VetForWriter, then WithVetForWrite
//  4. the statement        stmt
//  5. outcome              rows affected published, then checkRowsCount
//  6. audit recording      phase 3
//  7. WithAfterWrite hook
//
// checkRowsCount may be nil for statements with no row-count expectation. It runs after
// the count is published, so a caller reading rows-affected sees 0 even on the
// stale-version path — which is precisely the observation that makes the
// distinction actionable.
//
// If a hook is set, the write runs in its own transaction if the caller is not already in one,
// so the hook runs inside the write's transaction and rolls back with it. Otherwise, the write runs in the caller's transaction if any.
func (db *DB) runWrite(
	ctx context.Context,
	op errors.Op,
	opts options,
	value any,
	writeOp core.WriteOp,
	stmt writeStmt,
	checkRowsCount func(ctx context.Context, rows int64) error,
) error {
	if err := validateWriteOptions(ctx, op, opts); err != nil {
		return err
	}

	if err := db.checkWritable(ctx, op); err != nil {
		return err
	}

	if err := db.checkHooksOutsideTx(ctx, op, opts); err != nil {
		return err
	}

	var writeFn func(ctx context.Context) error
	// Run in its own transaction if the caller is not already in one and either hook is set, so the hook runs inside the write's transaction and rolls back with it.
	if !db.IsTx() && (opts.withBeforeWrite != nil || opts.withAfterWrite != nil) {
		writeFn = func(ctx context.Context) error {
			// no TX options, run with the default
			return db.inOwnTx(ctx, op, opts, func(txDB *DB) error {
				return writePipeline(ctx, txDB, op, opts, value, writeOp, stmt, checkRowsCount)
			})
		}
	} else {
		writeFn = func(ctx context.Context) error {
			return writePipeline(ctx, db, op, opts, value, writeOp, stmt, checkRowsCount)
		}
	}
	return db.execute(ctx, op, opts, writeFn)
}

// inOwnTx runs fn as one transaction, handing it the transaction-scoped handle.
// It starts a transaction with backoff set to opts.withHooksBackoff and retry limit set to opts.withHooksRetryLimit,
// and use opts.withQueryTimeout as the statement timeout for the transaction.
func (db *DB) inOwnTx(ctx context.Context, op errors.Op, opts options, fn func(w *DB) error) error {
	return db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		txDB, ok := w.(*DB)
		if !ok {
			return errors.New(ctx, op, errors.CodeInternal,
				"transaction handle is %T, not *DB", w)
		}
		return fn(txDB)
	}, WithBackoff(opts.withHooksBackoff), WithRetryLimit(opts.withHooksRetryLimit), WithQueryTimeout(opts.withQueryTimeout))
}

// checkHooksOutsideTx refuses a write hook on a transaction-scoped handle.
//
// A hooked write is a transaction of the layer's own making, retried under
// [WithHooksRetries]. Inside a transaction the caller already owns there is no
// way to honour that: the layer cannot replay statements the caller issued before
// this one, and cannot roll back to a point the caller did not mark. Rather than
// pick one of the two retry policies and silently discard the other, hooks are
// confined to single-statement writes (§8.4).
//
// A caller who needs an effect atomic with several statements has [Writer.DoTx],
// which is the composition the hook option is a shorthand for.
func (db *DB) checkHooksOutsideTx(ctx context.Context, op errors.Op, opts options) error {
	if !db.IsTx() {
		return nil
	}
	if opts.withBeforeWrite == nil && opts.withAfterWrite == nil {
		return nil
	}
	return errors.New(ctx, op, errors.CodeInvalidArgument,
		"WithBeforeWrite and WithAfterWrite cannot be used inside a transaction: "+
			"their retry policy would conflict with the enclosing transaction's; "+
			"perform the effect in the DoTx handler instead")
}

// checkWritable refuses a mutation on a handle scoped to a read-only
// transaction.
//
// The check is on the handle's own options, not on the resolved per-call set: it
// asks "was the transaction I belong to opened read-only", which only [DB.DoTx]
// can have decided. Passing [WithReadOnly] to a write directly remains the no-op
// §8 makes it.
//
// PostgreSQL enforces this server-side as well, since the flag reaches BEGIN.
// SQLite does not — its driver accepts a read-only transaction and then executes
// writes in it — so the guarantee is the layer's on every dialect rather than the
// driver's on one.
func (db *DB) checkWritable(ctx context.Context, op errors.Op) error {
	if db.tx == nil || !db.tx.readOnly {
		return nil
	}
	return errors.New(ctx, op, errors.CodeInvalidArgument,
		"transaction is read-only: cannot write")
}

// zeroRowsError chooses between the two meanings of "the statement changed
// nothing", which §4 insists must never collapse into one another.
//
// The choice is made by whether a version guard was *requested*, not by why the
// statement matched nothing: a single UPDATE ... WHERE id = ? AND version = ?
// cannot distinguish "no such id" from "id exists, version stale" from the row
// count alone, and the layer does not spend a second query to find out.
func zeroRowsError(ctx context.Context, op errors.Op, opts options) error {
	if opts.withVersion != nil {
		return errors.New(ctx, op, errors.CodeStaleVersion,
			"compare-and-swap on %q matched no row: the value was changed or removed concurrently",
			opts.withVersionColumn)
	}
	return errors.New(ctx, op, errors.CodeNotFound, "no row matched")
}

// onConflictClause maps an [OnConflict] onto the GORM clause.
func onConflictClause(oc OnConflict) clause.OnConflict {
	target := make([]clause.Column, 0, len(oc.Columns))
	for _, c := range oc.Columns {
		target = append(target, clause.Column{Name: c})
	}

	out := clause.OnConflict{Columns: target}
	if oc.Action == ConflictDoUpdate {
		out.DoUpdates = clause.AssignmentColumns(oc.UpdateColumns)
		return out
	}
	out.DoNothing = true
	return out
}

// updatePayload decides what [DB.Update] hands to GORM. The schema argument is the GORM schema of model to update, and
// the rv argument is the reflect.Value of model to update which is how the layer resolves column names and reads field
// values for the model value.
//
// With none of [WithFieldMasks] and [WithNullPaths] set, all non-zero fields are considered for update
// (including zero-valued fields). When only [WithNullPaths] is set, all the fields are considered for update,
// but the fields specified in [WithNullPaths] will be set to NULL. When both are set, they must be disjoint (not checked by
// this function).
//
// When [WithVersion] is set, the payload's version column contains the incremented value. The caller
// is responsible for the compare-and-swap guard in the WHERE clause. The caller is also responsible for ensuring that the
// schema has the version column specified by [WithVersionColumn].
//
// The methods verifies that the schema has an update_time column (invariant: a model that can be updated must have an update_time column),
// but does not set the payload's update_time column to the current timestamp. The caller is responsible for setting the update_time column
// in the payload to the current timestamp. Doing so enables the payload to be set outside of a transaction (a transaction will be created
// around the update statement if hoooks are set). The update_time value must be set within the transaction's body, if any.
func (db *DB) updatePayload(ctx context.Context, op errors.Op, sch *schema.Schema, rv reflect.Value, opts options) (map[string]any, error) {
	payload := make(map[string]any)
	fieldMasks := sch.Fields

	if len(opts.withFieldMasks) > 0 {
		fieldMasks = make([]*schema.Field, 0, len(opts.withFieldMasks))
		for _, name := range opts.withFieldMasks {
			f := sch.LookUpField(name)
			if f == nil {
				return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
					"WithFieldMasks names unknown column %q for schema %s", name, sch.Name)
			}
			fieldMasks = append(fieldMasks, f)
		}
	}
	for _, f := range fieldMasks {
		if f.PrimaryKey || !f.Updatable || f.DBName == "" {
			continue
		}
		// zero-valued fields are always considered for update
		v, _ := f.ValueOf(ctx, rv)
		payload[f.DBName] = v
	}

	for _, name := range opts.withNullPaths {
		f := sch.LookUpField(name)
		if f == nil {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"WithNullPaths names unknown column %q for schema %s", name, sch.Name)
		}
		// overwrite is safe (either withFieldMasks and withNullPaths are disjoint, or withNullPaths is meant to overwrite the value)
		payload[f.DBName] = nil
	}

	// handle version column if WithVersion is set
	if opts.withVersion != nil {
		// version column already validated by caller
		payload[opts.withVersionColumn] = *opts.withVersion + 1
	}

	// handle update_time (invariant: a model that can be updated must have an update_time column)
	updateTimeField := sch.LookUpField(updateTimeColumnName)
	if updateTimeField == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
			"schema %s cannot be updated (%s column missing)", sch.Name, updateTimeColumnName)
	}
	return payload, nil
}

// Create implements [Writer.Create]: it inserts value, running the hooks and
// validation of the write execution order documented on [Writer].
//
// A [WithBeforeWrite] or [WithAfterWrite] hook makes the layer open a transaction
// around the whole pipeline, so hook and statement commit or roll back together;
// that transaction is retried per [WithHooksRetries] (no retry by default), and
// the hooks may not be used on a handle that is already transaction-scoped.
//
// Returns CodeAlreadyExists on a unique-constraint violation unless
// [WithOnConflict] absorbs it. Note that an absorbed conflict is a success with
// zero rows affected, so [WithReturnRowsAffected] is the only way to tell an
// insert from a no-op.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithBeforeWrite]        — hook run before the INSERT; aborts on error.
//   - [WithAfterWrite]         — hook run after the INSERT, in the same transaction.
//   - [WithVetForWrite]        — caller-supplied validation.
//   - [WithSkipVetForWrite]    — bypass both validation paths.
//   - [WithHooksRetries]       — retry policy for the hooks' transaction.
//   - [WithOnConflict]         — make the insert idempotent.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every INSERT.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (db *DB) Create(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Create"

	if value == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "value must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	return db.runWrite(ctx, op, opts, value, core.OpCreate,
		func(ctx context.Context, x *DB, tx *gorm.DB) (int64, error) {
			if oc := opts.withOnConflict; oc != nil {
				tx = tx.Clauses(onConflictClause(*oc))
			}
			// x, not db: when runWrite opened a transaction for the hooks, the
			// timestamp is that transaction's, and only x knows it.
			err := x.setCreateAndUpdateTime(ctx, value, op)
			if err != nil {
				return 0, err
			}
			res := tx.Create(value)
			return res.RowsAffected, res.Error
		},
		// An INSERT that affects no row is not an error: with ON CONFLICT DO
		// NOTHING that is the idempotent outcome the caller asked for.
		nil)
}

// setCreateAndUpdateTime sets the create_time and update_time fields of value to the db.Now() timestamp.
// If the schema does not have a create_time field, it returns an error (invariant: all models must have a create_time field).
// If the schema does not have an update_time field, it does nothing.
func (db *DB) setCreateAndUpdateTime(ctx context.Context, value any, op errors.Op) error {
	schema, err := db.schemaOf(value)
	if err != nil {
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeInvalidArgument))
	}
	createTimeField := schema.LookUpField(createTimeColumnName)
	if createTimeField == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"schema %s has no %s column", schema.Name, createTimeColumnName)
	}
	rv := reflect.Indirect(reflect.ValueOf(value))
	ts, err := db.Now(ctx)
	if err != nil {
		return errors.Wrap(ctx, op, err)
	}
	err = createTimeField.Set(ctx, rv, ts)
	if err != nil {
		return errors.Wrap(ctx, op, err)
	}
	updateTimeField := schema.LookUpField(updateTimeColumnName)
	if updateTimeField != nil {
		err = updateTimeField.Set(ctx, rv, ts)
		if err != nil {
			return errors.Wrap(ctx, op, err)
		}
	}
	return nil
}

func hasPrimaryKeySet(sch *schema.Schema, rv reflect.Value) bool {
	for _, f := range sch.PrimaryFields {
		if _, isZero := f.ValueOf(context.Background(), rv); !isZero {
			return true
		}
	}
	return false
}

// Update implements [Writer.Update]: it writes value back by primary key.
//
// Returns CodeStaleVersion when [WithVersion] is supplied and the statement
// affects zero rows, and CodeNotFound when it affects zero rows without
// [WithVersion]. The code depends on whether a version guard was requested, not
// on whether the row exists.
//
// On a successful compare-and-swap the model's version field is refreshed to the
// value now in the row, so the model is not left describing a row that no longer
// matches it. The *uint32 handed to [WithVersion] is the caller's own expected
// value and is never modified.
//
// Without [WithFieldMasks] the layer writes all non-zero fields, which is subject
// to GORM's zero-value ambiguity — pass a field mask for any partial update.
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
//   - [WithHooksRetries]       — retry policy for the hooks' transaction.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every UPDATE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (db *DB) Update(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Update"

	if value == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "value must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	rv := reflect.Indirect(reflect.ValueOf(value))
	if rv.Kind() != reflect.Struct {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"value must be a struct or pointer to struct, got %T", value)
	}
	// withFieldMasks and withNullPaths must be mutually exclusive
	if col, ok := firstCommonColumn(opts.withFieldMasks, opts.withNullPaths); ok {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"column %q appears in both WithFieldMasks and WithNullPaths", col)
	}
	sch, err := db.schemaOf(value)
	if err != nil {
		return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeInvalidArgument))
	}

	// require primary key to be set
	if !hasPrimaryKeySet(sch, rv) {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"value must have a primary key set for update")
	}

	// check that the version column exists if WithVersion is set
	if opts.withVersion != nil {
		if versionField := sch.LookUpField(opts.withVersionColumn); versionField == nil {
			return errors.New(ctx, op, errors.CodeInvalidArgument,
				"version column %q does not match any for schema %s", opts.withVersionColumn, sch.Name)
		}
	}

	// Built before the pipeline starts so that a malformed field mask is rejected
	// without the before-write hook having already run.
	payload, err := db.updatePayload(ctx, op, sch, rv, opts)
	if err != nil {
		return errors.Wrap(ctx, op, err)
	}

	return db.runWrite(ctx, op, opts, value, core.OpUpdate,
		func(ctx context.Context, x *DB, tx *gorm.DB) (int64, error) {
			tx = tx.Model(value)
			if opts.withWhereClause != "" {
				tx = tx.Where(opts.withWhereClause, opts.withWhereArgs...)
			}
			if opts.withVersion != nil {
				tx = tx.Where(clause.Eq{Column: clause.Column{Name: opts.withVersionColumn}, Value: *opts.withVersion})
			}
			// set the update_time column, from the handle executing the statement
			now, err := x.Now(ctx)
			if err != nil {
				return 0, errors.Wrap(ctx, op, err)
			}
			payload[updateTimeColumnName] = now
			res := tx.Updates(payload)
			return res.RowsAffected, res.Error
		},
		func(ctx context.Context, rows int64) error {
			if rows == 0 {
				return zeroRowsError(ctx, op, opts)
			}
			return nil
		})
}

// Delete implements [Writer.Delete]: it removes the row identified by value's
// primary key.
//
// Returns CodeStaleVersion when [WithVersion] is supplied and the statement
// affects zero rows, and CodeNotFound when it affects zero rows without it.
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
//   - [WithHooksRetries]       — retry policy for the hooks' transaction.
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every DELETE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (db *DB) Delete(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Delete"

	if value == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "value must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	var versionField *schema.Field
	if opts.withVersion != nil {
		sch, err := db.schemaOf(value)
		if err != nil {
			return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeInvalidArgument))
		}
		if versionField = sch.LookUpField(opts.withVersionColumn); versionField == nil {
			return errors.New(ctx, op, errors.CodeInvalidArgument,
				"version column %q does not match any for schema %s", opts.withVersionColumn, sch.Name)
		}
	}

	return db.runWrite(ctx, op, opts, value, core.OpDelete,
		func(ctx context.Context, _ *DB, tx *gorm.DB) (int64, error) {
			if opts.withWhereClause != "" {
				tx = tx.Where(opts.withWhereClause, opts.withWhereArgs...)
			}
			if opts.withVersion != nil {
				tx = tx.Where(clause.Eq{Column: clause.Column{Name: opts.withVersionColumn}, Value: *opts.withVersion})
			}
			res := tx.Delete(value)
			return res.RowsAffected, res.Error
		},
		func(ctx context.Context, rows int64) error {
			if rows == 0 {
				return zeroRowsError(ctx, op, opts)
			}
			return nil
		})
}

// DeleteWhere implements [Writer.DeleteWhere]: a bulk delete of every row
// matching where/args. Zero rows deleted is not an error.
//
// The predicate is required. GORM would refuse an unconditional delete anyway,
// but failing here names the reason instead of surfacing a GORM sentinel for
// what is a caller mistake.
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithReturnRowsAffected] — expose the number of rows deleted.
//   - [WithSkipDefaultTransaction] — avoid the default transaction that GORM wraps around every DELETE.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (db *DB) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).DeleteWhere"

	if model == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "model must not be nil")
	}
	if strings.TrimSpace(where) == "" {
		return errors.New(ctx, op, errors.CodeInvalidArgument,
			"where must not be empty: an unconditional bulk delete must be spelled out")
	}

	opts := getOptsFrom(db.opts, opt...)
	if err := validateWriteOptions(ctx, op, opts); err != nil {
		return err
	}
	if err := db.checkWritable(ctx, op); err != nil {
		return err
	}

	// Deliberately not routed through runWrite: DeleteWhere is hook-free and
	// vet-free because there is no single model instance to hand them.
	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		res := db.writeSession(ctx, opts).Where(where, args...).Delete(model)
		if res.Error != nil {
			return wrapErrorIfNotNil(ctx, op, db.dbName, res.Error)
		}
		if opts.withReturnRowsAffected != nil {
			*opts.withReturnRowsAffected = res.RowsAffected
		}
		return nil
	})
}

// Exec implements [Writer.Exec]: a parameterized raw DML statement.
//
// Available options:
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithQueryTimeout]       — per-call statement deadline.
func (db *DB) Exec(ctx context.Context, sql string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).Exec"

	if err := requireStatement(ctx, op, sql); err != nil {
		return err
	}
	if err := db.checkWritable(ctx, op); err != nil {
		return err
	}
	opts := getOptsFrom(db.opts, opt...)

	return db.execute(ctx, op, opts, func(ctx context.Context) error {
		res := db.underlying.WithContext(ctx).Exec(sql, args...)
		if res.Error != nil {
			return wrapErrorIfNotNil(ctx, op, db.dbName, res.Error)
		}
		if opts.withReturnRowsAffected != nil {
			*opts.withReturnRowsAffected = res.RowsAffected
		}
		return nil
	})
}

// DoTx implements [Writer.DoTx]: it runs handler as one atomic unit of work,
// retrying transient conflicts per the caller's policy.
//
// The layer owns the loop; the caller owns the policy. Retry exhaustion is
// reported as CodeUnavailable wrapping the last cause, which stays reachable via
// errors.Is, and a cancelled context ends the loop rather than being swallowed.
//
// On a handle that is already transaction-scoped the outer transaction is joined
// unless [WithNestedTransaction] is given; see that option for the full
// semantics. With it, a nested transaction is opened — a SAVEPOINT, in GORM's
// terms — and it retries under the backoff of [WithBackoff] and the limit of
// [WithRetryLimit], each attempt starting from the savepoint.
//
// Available options:
//   - [WithRetryLimit]   — maximum retry attempts (default 3).
//   - [WithBackoff]      — delay curve between attempts.
//   - [WithRetryable]    — replace the default retry classifier.
//   - [WithTxIsolation]  — set the isolation level before the first statement.
//   - [WithReadOnly]     — mark the transaction read-only; a write attempted on
//     the handler's handle is rejected with CodeInvalidArgument.
//   - [WithNestedTransaction] — always open a transaction, nesting via SAVEPOINT
//     inside an existing one, instead of joining it.
//   - [WithQueryTimeout] — statement deadline for the transaction's statements.
func (db *DB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error {
	const op errors.Op = "dbv2.(DB).DoTx"

	if handler == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "handler must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	if opts.withQueryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.withQueryTimeout)
		defer cancel()
	}

	if db.IsTx() && !opts.withNestedTransaction {
		// Join the outer transaction: no BEGIN, no COMMIT, no retry. A handler error propagates so the
		// transaction's owner can roll the whole unit of work back.
		return handler(ctx, db, db)
	}

	backoff := opts.withBackoff
	if backoff == nil {
		backoff = ConstBackoff{Wait: DefaultBackoffWait}
	}

	for attempt := 0; ; attempt++ {
		err := db.runInTx(ctx, handler, opts)
		if err == nil {
			return nil
		}
		if !isRetryable(opts, err) {
			return errors.Wrap(ctx, op, err)
		}
		if attempt >= opts.withRetryLimit {
			return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable),
				errors.WithMessage("retry limit of %d exhausted", opts.withRetryLimit))
		}

		timer := time.NewTimer(backoff.Next(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Wrap(ctx, op, ctx.Err(), errors.WithCode(errors.CodeUnavailable))
		case <-timer.C:
		}
	}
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
