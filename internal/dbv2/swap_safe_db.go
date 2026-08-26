package dbv2

import (
	"context"
	"sync"
	"time"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// SwapSafeDB is a [DB] whose underlying connection can be replaced atomically
// while operations are in flight.
//
// Every [Reader] and [Writer] method delegates to the embedded *[DB] while
// holding a read lock; [SwapSafeDB.Swap] takes the exclusive lock, so it waits
// for in-flight operations to finish before replacing the handle and closing the
// old one. No operation ever observes a half-swapped handle.
//
// Use it in long-lived services that must survive credential rotation, replica
// promotion or failover without a restart. Use a bare *[DB] in tests and
// single-node services, which then pay no locking cost. Both satisfy
// [ReadWriter], so the choice is a deployment concern invisible to repositories.
//
// The mutex protects the identity of the handle, not the statements themselves:
// concurrent reads and writes proceed in parallel under the read lock exactly as
// they would on a bare *DB.
type SwapSafeDB struct {
	// mu guards DB.underlying. Read-locked by every operation, write-locked only
	// by Swap.
	mu sync.RWMutex

	// DB is the embedded handle. Its methods are shadowed below so that every
	// entry point acquires mu; promoting them unguarded would defeat the type.
	*DB
}

var _ ReadWriter = (*SwapSafeDB)(nil)

// NewSwapSafe wraps db so its connection can be swapped safely.
//
// db must not be used directly afterwards: an operation issued through the bare
// handle bypasses the lock and can race a concurrent [SwapSafeDB.Swap].
//
// Available options:
//   - None. Configuration belongs to the wrapped [DB], set in [Open].
func NewSwapSafe(db *DB) *SwapSafeDB {
	return &SwapSafeDB{DB: db}
}

// Swap atomically replaces the underlying connection with newDB and closes the
// old one.
//
// It acquires the exclusive lock, which blocks until every in-flight Reader and
// Writer call has returned; replaces the handle; releases the lock; and only then
// closes the previous connection, so no operation is cut off mid-statement.
//
// Returns CodeInvalidArgument when newDB is nil. Safe for concurrent use.
//
// Available options:
//   - None.
func (s *SwapSafeDB) Swap(ctx context.Context, newDB *gorm.DB) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Swap"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Escape shadows [DB.Escape], holding the read lock for the duration of fn so it
// executes against a stable *gorm.DB even if [SwapSafeDB.Swap] is called
// concurrently.
//
// Available options:
//   - Any option; resolved and passed through to fn.
func (s *SwapSafeDB) Escape(fn func(*gorm.DB, ...Option) error, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Escape"
	return errors.New(context.Background(), op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Ping shadows [DB.Ping] under the read lock.
//
// Available options:
//   - [WithQueryTimeout] — bound the round-trip.
func (s *SwapSafeDB) Ping(ctx context.Context, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Ping"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Close shadows [DB.Close] under the exclusive lock, so it cannot run
// concurrently with an in-flight operation or a [SwapSafeDB.Swap].
//
// Available options:
//   - None.
func (s *SwapSafeDB) Close() error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Close"
	return errors.New(context.Background(), op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// ---------------------------------------------------------------------------
// Reader — read-locked delegations
// ---------------------------------------------------------------------------

// LookupByID shadows [DB.LookupByID] under the read lock. Semantics are
// identical; see [Reader.LookupByID].
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an extra WHERE predicate to the lookup.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (s *SwapSafeDB) LookupByID(ctx context.Context, dest any, id string, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).LookupByID"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// LookupWhere shadows [DB.LookupWhere] under the read lock. Semantics are
// identical; see [Reader.LookupWhere].
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an additional WHERE predicate.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
func (s *SwapSafeDB) LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).LookupWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// FindWhere shadows [DB.FindWhere] under the read lock. Semantics are
// identical; see [Reader.FindWhere].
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
func (s *SwapSafeDB) FindWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).FindWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Query shadows [DB.Query] under the read lock. Semantics are identical; see
// [Reader.Query].
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (s *SwapSafeDB) Query(ctx context.Context, dest any, sql string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Query"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// ScanRows shadows [DB.ScanRows] under the read lock, held for the whole scan so
// the cursor cannot outlive its connection. Semantics are identical; see
// [Reader.ScanRows].
//
// Available options:
//   - [WithQueryTimeout] — per-call statement deadline.
//   - [WithPrimary]      — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]      — wait for a replica to catch up before reading.
func (s *SwapSafeDB) ScanRows(ctx context.Context, sql string, args []any, fn func(Rows) error, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).ScanRows"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// IsTx shadows [DB.IsTx] under the read lock. A SwapSafeDB is never itself
// transaction-scoped: the transaction handle passed to a [TxHandler] is a bare
// *[DB], because a transaction is pinned to one connection and cannot be swapped.
//
// Available options:
//   - None.
func (s *SwapSafeDB) IsTx() bool {
	return false
}

// Now shadows [DB.Now] under the read lock. Semantics are identical; see
// [Writer.Now].
//
// Available options:
//   - None.
func (s *SwapSafeDB) Now(ctx context.Context) (time.Time, error) {
	const op errors.Op = "dbv2.(*SwapSafeDB).Now"
	return time.Time{}, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// ---------------------------------------------------------------------------
// Writer — read-locked delegations
// ---------------------------------------------------------------------------

// Create shadows [DB.Create] under the read lock. Semantics are identical; see
// [Writer.Create].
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (s *SwapSafeDB) Create(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Create"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Update shadows [DB.Update] under the read lock. Semantics are identical; see
// [Writer.Update].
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (s *SwapSafeDB) Update(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Update"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Delete shadows [DB.Delete] under the read lock. Semantics are identical; see
// [Writer.Delete].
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
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (s *SwapSafeDB) Delete(ctx context.Context, value any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Delete"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// DeleteWhere shadows [DB.DeleteWhere] under the read lock. Semantics are
// identical; see [Writer.DeleteWhere].
//
// Available options:
//   - [WithTableName]          — override the GORM-derived table name.
//   - [WithReturnRowsAffected] — expose the number of rows deleted.
//   - [WithQueryTimeout]       — per-call statement deadline.
//   - [WithOperation]          — record the mutation instead of writing an entry.
//   - [WithOplog]              — write an audit entry in this transaction.
//   - [WithDomain]             — select the audit shard.
//   - [WithOplogMetadata]      — attach key/value context to the audit entry.
//   - [WithOplogKeyName]       — override the audit wrapping key.
func (s *SwapSafeDB) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).DeleteWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Exec shadows [DB.Exec] under the read lock. Semantics are identical; see
// [Writer.Exec].
//
// Available options:
//   - [WithReturnRowsAffected] — expose the rows-affected count.
//   - [WithQueryTimeout]       — per-call statement deadline.
func (s *SwapSafeDB) Exec(ctx context.Context, sql string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).Exec"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// DoTx shadows [DB.DoTx], holding the read lock for the whole transaction — a
// transaction is pinned to one connection, so the handle must not be swapped
// underneath it. Semantics are otherwise identical; see [Writer.DoTx].
//
// Note that a long transaction therefore delays a concurrent
// [SwapSafeDB.Swap] until it commits or rolls back.
//
// Available options:
//   - [WithRetryLimit]   — maximum retry attempts (default 3).
//   - [WithBackoff]      — delay curve between attempts.
//   - [WithRetryable]    — replace the default retry classifier.
//   - [WithTxIsolation]  — set the isolation level before the first statement.
//   - [WithReadOnly]     — mark the transaction read-only.
//   - [WithNestedTransaction] — always open a transaction, nesting via SAVEPOINT
//     inside an existing one, instead of joining it.
//   - [WithQueryTimeout] — statement deadline for the transaction's statements.
func (s *SwapSafeDB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error {
	const op errors.Op = "dbv2.(*SwapSafeDB).DoTx"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// AdvisoryLock shadows [DB.AdvisoryLock] under the read lock, which is held until
// the returned unlock function is called — the lock lives on a connection that
// must not be swapped while held. Semantics are otherwise identical; see
// [Writer.AdvisoryLock].
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (s *SwapSafeDB) AdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, error) {
	const op errors.Op = "dbv2.(*SwapSafeDB).AdvisoryLock"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// TryAdvisoryLock shadows [DB.TryAdvisoryLock] with the same locking discipline as
// [SwapSafeDB.AdvisoryLock]. See [Writer.TryAdvisoryLock].
//
// Available options:
//   - [WithQueryTimeout] — bound the acquisition attempt.
func (s *SwapSafeDB) TryAdvisoryLock(ctx context.Context, key uint64, opt ...Option) (func() error, bool, error) {
	const op errors.Op = "dbv2.(*SwapSafeDB).TryAdvisoryLock"
	return nil, false, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}
