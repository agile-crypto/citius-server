package dbv2

import (
	"context"
	"time"
)

// TxHandler is the unit of work executed inside a transaction by [Writer.DoTx].
//
// r and w are backed by the transaction-scoped connection and must not be used
// after the handler returns. A non-nil return triggers rollback; nil triggers
// commit.
//
// Reader and Writer are passed separately so that a handler body makes explicit
// which statements read and which mutate.
type TxHandler func(ctx context.Context, r Reader, w Writer) error

// Rows is a layer-owned cursor over a result set, handed to the callback of
// [Reader.ScanRows]. It deliberately mirrors the subset of *sql.Rows the layer
// needs, so callers never receive a driver type.
//
// The cursor is only valid for the duration of the callback; the layer closes it.
type Rows interface {
	// Next advances to the next row, reporting false when the set is exhausted
	// or an error occurred. Check Err after the loop.
	Next() bool

	// Scan copies the current row's columns into dest.
	Scan(dest ...any) error

	// Err returns the error, if any, that terminated iteration.
	Err() error
}

// Reader abstracts the read side of a database handle.
//
// Repositories must depend on Reader, never on *gorm.DB. It is the mockable
// seam for all data access: a gomock-generated Reader is sufficient to unit-test
// any repository read path.
type Reader interface {
	// LookupByID populates dest (a pointer to a GORM model) from the row with
	// the given primary key.
	//
	// Returns CodeNotFound when no row matches.
	//
	// Available options:
	//   - [WithTableName]      — override the GORM-derived table name.
	//   - [WithWhereClause]    — append an extra WHERE predicate to the lookup.
	//   - [WithLockForUpdate]  — take a row lock (only inside a transaction).
	//   - [WithQueryTimeout]   — per-call statement deadline.
	//   - [WithPrimary]        — force the read to the primary, bypassing replicas.
	//   - [WithLSNWait]        — wait for a replica to catch up before reading.
	LookupByID(ctx context.Context, dest any, id string, opt ...Option) error

	// LookupWhere populates dest (a pointer to a GORM model) from the single row
	// matching where/args.
	//
	// Returns CodeNotFound when no row matches, and CodeMultipleRecords when the
	// predicate matches more than one — an ambiguous single-row lookup is an
	// error, never a silent "first match wins".
	//
	// Available options:
	//   - [WithTableName]      — override the GORM-derived table name.
	//   - [WithWhereClause]    — append an additional WHERE predicate.
	//   - [WithLockForUpdate]  — take a row lock (only inside a transaction).
	//   - [WithQueryTimeout]   — per-call statement deadline.
	//   - [WithPrimary]        — force the read to the primary, bypassing replicas.
	//   - [WithLSNWait]        — wait for a replica to catch up before reading.
	LookupWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error

	// SearchWhere populates dest (a pointer to a slice of GORM models) with every
	// row matching where/args.
	//
	// An empty result is not an error: dest is left as an empty slice.
	//
	// Available options:
	//   - [WithTableName]      — override the GORM-derived table name.
	//   - [WithWhereClause]    — append an additional WHERE predicate.
	//   - [WithLimit]          — bound the number of rows returned.
	//   - [WithOrder]          — impose a deterministic ordering.
	//   - [WithLockForUpdate]  — take row locks (only inside a transaction).
	//   - [WithQueryTimeout]   — per-call statement deadline.
	//   - [WithPrimary]        — force the read to the primary, bypassing replicas.
	//   - [WithLSNWait]        — wait for a replica to catch up before reading.
	SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error

	// Query runs a parameterized raw SELECT and scans the result into dest,
	// which may be a struct pointer or a pointer to a slice.
	//
	// This is the safe raw-SQL surface: the layer owns parameterization, so
	// callers get raw expressiveness without an injection risk and without
	// touching *gorm.DB. Prefer the structured methods above where they suffice.
	//
	// Available options:
	//   - [WithQueryTimeout]   — per-call statement deadline.
	//   - [WithPrimary]        — force the read to the primary, bypassing replicas.
	//   - [WithLSNWait]        — wait for a replica to catch up before reading.
	Query(ctx context.Context, dest any, sql string, args []any, opt ...Option) error

	// ScanRows runs a parameterized raw SELECT and invokes fn with a cursor over
	// the result, for sets too large to materialize in memory.
	//
	// The cursor is closed by the layer when fn returns. An error from fn aborts
	// iteration and is returned to the caller.
	//
	// Available options:
	//   - [WithQueryTimeout]   — per-call statement deadline.
	//   - [WithPrimary]        — force the read to the primary, bypassing replicas.
	//   - [WithLSNWait]        — wait for a replica to catch up before reading.
	ScanRows(ctx context.Context, sql string, args []any, fn func(Rows) error, opt ...Option) error

	// IsTx reports whether this handle is scoped to an open transaction.
	//
	// It lets a repository method join a caller's transaction instead of opening
	// its own, which is what makes the same method usable standalone or inside an
	// orchestrator's [Writer.DoTx].
	//
	// Available options:
	//   - None.
	IsTx() bool

	// Now returns the timestamp of the enclosing transaction, or the current
	// statement time outside a transaction.
	//
	// Every row written in one unit of work must carry the same timestamp: the
	// oplog chain hashes its create time (so the value written and the value
	// hashed must be identical), and per-statement autoCreateTime cannot
	// guarantee that.
	//
	// Available options:
	//   - None.
	Now(ctx context.Context) (time.Time, error)
}

// Writer abstracts the write side of a database handle, and is the single choke
// point through which every mutation flows.
//
// Repositories must depend on Writer, never on *gorm.DB. Because all writes pass
// through here, write-time invariants (validation, field masks, optimistic
// locking, audit) are structurally enforced rather than conventional.
//
// # Write execution order
//
// Create, Update and Delete all follow the same order:
//
//	1. circuit breaker            — CodeUnavailable if open, no statement issued
//	2. [WithBeforeWrite] hook     — non-nil return aborts the write
//	3. validation                 — core.VetForWriter on the model, then any
//	                                [WithVetForWrite] fn, unless [WithSkipVetForWrite]
//	4. the statement              — field masks, null paths, predicates, version
//	                                CAS, ON CONFLICT and locking applied here
//	5. outcome                    — rows affected published via [WithReturnRowsAffected];
//	                                zero rows under a version guard is CodeStaleVersion,
//	                                zero rows without one is CodeNotFound
//	6. [WithAfterWrite] hook      — runs in the same transaction; a non-nil return
//	                                rolls the write back atomically
//	7. audit                      — [WithOplog] appends an entry, or [WithOperation]
//	                                records the mutation for the caller to batch
//
// DeleteWhere and Exec skip steps 2, 3 and 6 by contract.
type Writer interface {
	// Create inserts value into the database.
	//
	// Returns CodeAlreadyExists on a unique-constraint violation, unless
	// [WithOnConflict] absorbs it.
	//
	// Available options:
	//   - [WithTableName]           — override the GORM-derived table name.
	//   - [WithBeforeWrite]         — hook run before the INSERT; aborts on error.
	//   - [WithAfterWrite]          — hook run after the INSERT, in the same transaction.
	//   - [WithVetForWrite]         — caller-supplied validation.
	//   - [WithSkipVetForWrite]     — bypass both validation paths.
	//   - [WithOnConflict]          — make the insert idempotent (ON CONFLICT).
	//   - [WithReturnRowsAffected]  — expose the rows-affected count.
	//   - [WithQueryTimeout]        — per-call statement deadline.
	//   - [WithOperation]           — record the mutation instead of writing an entry.
	//   - [WithOplog]               — write an audit entry in this transaction.
	//   - [WithDomain]              — select the audit shard.
	//   - [WithOplogMetadata]       — attach key/value context to the audit entry.
	//   - [WithOplogKeyID]          — override the audit wrapping key.
	Create(ctx context.Context, value any, opt ...Option) error

	// Update writes value back to the database, keyed by its primary key.
	//
	// Returns CodeNotFound when no row carries the key, and CodeStaleVersion when
	// a [WithVersion] compare-and-swap guard matched zero rows. These are
	// distinct outcomes: the first means the resource is gone, the second means
	// the caller lost a race and should re-read and retry.
	//
	// Without [WithFieldMasks] the layer writes all non-zero fields, which is
	// subject to GORM's zero-value ambiguity — pass a field mask for any partial
	// update.
	//
	// Available options:
	//   - [WithTableName]           — override the GORM-derived table name.
	//   - [WithFieldMasks]          — write exactly the named columns.
	//   - [WithNullPaths]           — set the named columns to NULL.
	//   - [WithVersion]             — compare-and-swap on a version column.
	//   - [WithVersionColumn]       — name that column (default "version").
	//   - [WithWhereClause]         — add an arbitrary guard predicate.
	//   - [WithBeforeWrite]         — hook run before the UPDATE; aborts on error.
	//   - [WithAfterWrite]          — hook run after the UPDATE, in the same transaction.
	//   - [WithVetForWrite]         — caller-supplied validation.
	//   - [WithSkipVetForWrite]     — bypass both validation paths.
	//   - [WithReturnRowsAffected]  — expose the rows-affected count.
	//   - [WithQueryTimeout]        — per-call statement deadline.
	//   - [WithOperation]           — record the mutation instead of writing an entry.
	//   - [WithOplog]               — write an audit entry in this transaction.
	//   - [WithDomain]              — select the audit shard.
	//   - [WithOplogMetadata]       — attach key/value context to the audit entry.
	//   - [WithOplogKeyID]          — override the audit wrapping key.
	Update(ctx context.Context, value any, opt ...Option) error

	// Delete removes the row identified by value's primary key.
	//
	// Returns CodeNotFound when no row matches, and CodeStaleVersion when a
	// [WithVersion] guard matched zero rows.
	//
	// Available options:
	//   - [WithTableName]           — override the GORM-derived table name.
	//   - [WithVersion]             — compare-and-swap on a version column.
	//   - [WithVersionColumn]       — name that column (default "version").
	//   - [WithWhereClause]         — add an arbitrary guard predicate.
	//   - [WithBeforeWrite]         — hook run before the DELETE; aborts on error.
	//   - [WithAfterWrite]          — hook run after the DELETE, in the same transaction.
	//   - [WithVetForWrite]         — caller-supplied validation.
	//   - [WithSkipVetForWrite]     — bypass both validation paths.
	//   - [WithReturnRowsAffected]  — expose the rows-affected count.
	//   - [WithQueryTimeout]        — per-call statement deadline.
	//   - [WithOperation]           — record the mutation instead of writing an entry.
	//   - [WithOplog]               — write an audit entry in this transaction.
	//   - [WithDomain]              — select the audit shard.
	//   - [WithOplogMetadata]       — attach key/value context to the audit entry.
	//   - [WithOplogKeyID]          — override the audit wrapping key.
	Delete(ctx context.Context, value any, opt ...Option) error

	// DeleteWhere removes every row matching where/args. model is an empty struct
	// instance used only for table resolution.
	//
	// Deleting zero rows is not an error. DeleteWhere is hook-free and vet-free
	// by contract: [WithBeforeWrite], [WithAfterWrite], [WithVetForWrite] and
	// per-row validation are never invoked, because there is no single model
	// instance to hand them. This is a documented guarantee, not an oversight.
	//
	// Available options:
	//   - [WithTableName]           — override the GORM-derived table name.
	//   - [WithReturnRowsAffected]  — expose the number of rows deleted.
	//   - [WithQueryTimeout]        — per-call statement deadline.
	//   - [WithOperation]           — record the mutation instead of writing an entry.
	//   - [WithOplog]               — write an audit entry in this transaction.
	//   - [WithDomain]              — select the audit shard.
	//   - [WithOplogMetadata]       — attach key/value context to the audit entry.
	//   - [WithOplogKeyID]          — override the audit wrapping key.
	DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error

	// Exec runs a parameterized raw DML statement (INSERT/UPDATE/DELETE/DDL).
	//
	// Like [Reader.Query] this is the safe raw surface: the layer owns
	// parameterization. Hooks, validation and audit do not apply — a caller that
	// needs them must use the structured methods.
	//
	// Available options:
	//   - [WithReturnRowsAffected]  — expose the rows-affected count.
	//   - [WithQueryTimeout]        — per-call statement deadline.
	Exec(ctx context.Context, sql string, args []any, opt ...Option) error

	// DoTx executes handler as one atomic unit of work, retrying transient
	// conflicts.
	//
	// The layer owns the transaction lifecycle and the retry loop; the caller owns
	// the retry policy via [WithRetryLimit], [WithBackoff] and [WithRetryable].
	// Retry exhaustion returns CodeUnavailable wrapping the last cause.
	//
	// When the receiver is already transaction-scoped ([Reader.IsTx] is true),
	// the default is to join the outer transaction: no BEGIN, no COMMIT, no retry
	// loop, and a handler error propagates to fail the whole unit of work. Pass
	// [WithSavepoint] to nest instead.
	//
	// Available options:
	//   - [WithRetryLimit]     — maximum retry attempts (default 3).
	//   - [WithBackoff]        — delay curve between attempts.
	//   - [WithRetryable]      — replace the default retry classifier.
	//   - [WithTxIsolation]    — set the isolation level before the first statement.
	//   - [WithReadOnly]       — mark the transaction read-only.
	//   - [WithSavepoint]      — nest via SAVEPOINT instead of joining the outer tx.
	//   - [WithQueryTimeout]   — statement deadline for the transaction's statements.
	DoTx(ctx context.Context, handler TxHandler, opt ...Option) error

	// AdvisoryLock acquires a cross-process advisory lock on key, blocking until
	// it is granted or ctx expires. The returned unlock function releases it and
	// must be called exactly once.
	//
	// This is the mutual-exclusion primitive for single-runner work and
	// leader-guarded sections. Leader election, leases and fencing-token
	// protocols are built above the layer, not here.
	//
	// Advisory locks live on Writer because their scope is the connection or
	// transaction this handle represents: a session lock taken on one pooled
	// connection and released on another is a bug the interface must not permit.
	//
	// Available options:
	//   - [WithQueryTimeout]   — bound the acquisition attempt.
	AdvisoryLock(ctx context.Context, key uint64, opt ...Option) (unlock func() error, err error)

	// TryAdvisoryLock attempts to acquire the advisory lock on key without
	// blocking. It reports whether the lock was granted; unlock is nil when it
	// was not.
	//
	// Available options:
	//   - [WithQueryTimeout]   — bound the acquisition attempt.
	TryAdvisoryLock(ctx context.Context, key uint64, opt ...Option) (unlock func() error, acquired bool, err error)
}

// ReadWriter composes [Reader] and [Writer].
//
// It is the dependency of any repository that both reads and writes, and is
// satisfied by *[DB], *[SwapSafeDB] and every transaction-scoped handle — which
// is precisely what lets a repository method run standalone or inside an
// orchestrator's transaction with no change.
type ReadWriter interface {
	Reader
	Writer
}
