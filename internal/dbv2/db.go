package dbv2

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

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
	// underlying is the GORM handle. Inside a transaction it is the
	// transaction-scoped handle, which is what makes every write in a unit of
	// work — including the audit entry — part of the same transaction.
	underlying *gorm.DB

	// opts is resolved once at construction and treated as immutable. Per-call
	// options are layered over it by [getOptsFrom], never written back.
	opts options
}

var _ ReadWriter = (*DB)(nil)

// New opens a database connection and returns a ready [DB].
//
// It applies opt, configures the connection pool, registers the read-replica
// resolver when [WithReadReplicas] is given, installs the slog-backed GORM
// logger, and confirms connectivity with [DB.Ping] before returning — so a
// non-nil DB is always a live one.
//
// dialector keeps the layer driver-agnostic: PostgreSQL is the deployment target
// and SQLite is used in tests, but neither driver is imported here. Capabilities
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
	const op errors.Op = "dbv2.New"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// newDB wraps an existing GORM handle without opening a connection or touching
// pool configuration.
//
// It is the constructor used for transaction-scoped handles — a shallow copy of
// the receiver with the transaction's *gorm.DB — and by tests that need a handle
// over a connection they opened themselves.
func newDB(gdb *gorm.DB, opts options) *DB {
	return &DB{underlying: gdb, opts: opts}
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
func (db *DB) Escape(fn func(*gorm.DB, ...Option) error, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Escape"
	return errors.New(context.Background(), op, errors.CodeNotImplemented, "phase 0: not implemented")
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
	const op errors.Op = "dbv2.(*DB).Ping"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Close closes the underlying sql.DB, releasing all pooled connections.
//
// After Close every operation on this handle fails. Close is not safe to call
// concurrently with in-flight operations on a bare *DB; use [SwapSafeDB] where
// that ordering cannot be guaranteed.
//
// Available options:
//   - None.
func (db *DB) Close() error {
	const op errors.Op = "dbv2.(*DB).Close"
	return errors.New(context.Background(), op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

// LookupByID implements [Reader.LookupByID]: it populates dest from the row with
// the given primary key, returning CodeNotFound when no row matches.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an extra WHERE predicate to the lookup.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupByID(ctx context.Context, dest any, id string, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).LookupByID"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// LookupWhere implements [Reader.LookupWhere]: it populates dest from the single
// row matching where/args, returning CodeNotFound when none matches and
// CodeMultipleRecords when more than one does.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an additional WHERE predicate.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (db *DB) LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).LookupWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// SearchWhere implements [Reader.SearchWhere]: it populates the slice dest with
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
func (db *DB) SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).SearchWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Query implements [Reader.Query]: a parameterized raw SELECT scanned into dest.
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (db *DB) Query(ctx context.Context, dest any, sql string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Query"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// ScanRows implements [Reader.ScanRows]: a parameterized raw SELECT streamed to
// fn one row at a time. The layer closes the cursor when fn returns.
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (db *DB) ScanRows(ctx context.Context, sql string, args []any, fn func(Rows) error, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).ScanRows"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// IsTx implements [Reader.IsTx]: it reports whether this handle is scoped to an
// open transaction.
//
// Available options:
//   - None.
func (db *DB) IsTx() bool {
	return false
}

// Now implements [Reader.Now]: the enclosing transaction's timestamp, or the
// current statement time outside a transaction.
//
// Available options:
//   - None.
func (db *DB) Now(ctx context.Context) (time.Time, error) {
	const op errors.Op = "dbv2.(*DB).Now"
	return time.Time{}, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Create(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Create"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Update implements [Writer.Update]: it writes value back by primary key.
//
// Returns CodeNotFound when the key is absent and CodeStaleVersion when a
// [WithVersion] guard matched zero rows — distinct outcomes, deliberately.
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Update(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Update"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyID]         — override the audit wrapping key.
func (db *DB) Delete(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Delete"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// DeleteWhere implements [Writer.DeleteWhere]: a bulk delete of every row
// matching where/args. Zero rows deleted is not an error, and hooks and
// validation are never invoked.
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
	const op errors.Op = "dbv2.(*DB).DeleteWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Exec implements [Writer.Exec]: a parameterized raw DML statement. Hooks,
// validation and audit do not apply.
//
// Available options:
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithQueryTimeout]       — per-call statement deadline.
func (db *DB) Exec(ctx context.Context, sql string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*DB).Exec"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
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
	const op errors.Op = "dbv2.(*DB).DoTx"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// runInTx begins a transaction, builds a transaction-scoped *DB with [newDB],
// passes it to handler as both Reader and Writer, and commits or rolls back on
// the handler's return.
//
// It performs exactly one attempt; the retry loop belongs to [DB.DoTx].
func (db *DB) runInTx(ctx context.Context, handler TxHandler, opts options) error {
	const op errors.Op = "dbv2.(*DB).runInTx"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// AdvisoryLock implements [Writer.AdvisoryLock]: it blocks until the advisory
// lock on key is granted or ctx expires.
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (db *DB) AdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, error) {
	const op errors.Op = "dbv2.(*DB).AdvisoryLock"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// TryAdvisoryLock implements [Writer.TryAdvisoryLock]: a non-blocking acquisition
// attempt. unlock is nil when the lock was not granted.
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (db *DB) TryAdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, bool, error) {
	const op errors.Op = "dbv2.(*DB).TryAdvisoryLock"
	return nil, false, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}
