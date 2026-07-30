package dbv2

import (
	"context"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// The functions below restore compile-time type safety at call sites.
//
// Go forbids generic methods on interfaces, so [Reader] and [Writer] must take
// `any` if repositories are to depend on them and mock them. These generic
// wrappers close that gap: they allocate the destination, pass it through the
// `any`-typed method, and hand back a typed value. A caller therefore never
// declares a destination variable, never type-asserts a result, and cannot pass a
// mismatched model and destination.
//
// They take [Reader] / [Writer] rather than a concrete type, so the same call
// works against *[DB], *[SwapSafeDB], a transaction-scoped handle, or a mock.
// Every option accepted by the underlying method is accepted here and forwarded
// unchanged.

// LookupBy fetches the row with the given primary key and returns it as a typed
// pointer.
//
// Returns (nil, CodeNotFound) when no row matches.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an extra WHERE predicate to the lookup.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
//
// Example:
//
//	user, err := dbv2.LookupBy[User](ctx, r, "usr_01HX...")
func LookupBy[T any](ctx context.Context, r Reader, id string, opt ...Option) (*T, error) {
	const op errors.Op = "dbv2.LookupBy"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// LookupWhere fetches the single row matching where/args and returns it as a
// typed pointer.
//
// Returns (nil, CodeNotFound) when none matches, and (nil, CodeMultipleRecords)
// when more than one does.
//
// Available options:
//   - [WithTableName]     — override the GORM-derived table name.
//   - [WithWhereClause]   — append an additional WHERE predicate.
//   - [WithLockForUpdate] — take a row lock (only inside a transaction).
//   - [WithQueryTimeout]  — per-call statement deadline.
//   - [WithPrimary]       — force the read to the primary, bypassing replicas.
//   - [WithLSNWait]       — wait for a replica to catch up before reading.
//
// Example:
//
//	user, err := dbv2.LookupWhere[User](ctx, r, "email = ?", []any{email})
func LookupWhere[T any](ctx context.Context, r Reader, where string, args []any, opt ...Option) (*T, error) {
	const op errors.Op = "dbv2.LookupWhere"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// SearchWhere fetches every row matching where/args and returns them as a typed
// slice.
//
// Returns an empty slice, not an error, when nothing matches.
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
//
// Example:
//
//	pending, err := dbv2.SearchWhere[Key](ctx, r, "state = ?", []any{statePending},
//	    dbv2.WithOrder("create_time asc"), dbv2.WithLimit(100))
func SearchWhere[T any](ctx context.Context, r Reader, where string, args []any, opt ...Option) ([]*T, error) {
	const op errors.Op = "dbv2.SearchWhere"
	return nil, errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Create inserts value, running the hooks and validation of the write execution
// order documented on [Writer].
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
//
// Example:
//
//	err := dbv2.Create(ctx, w, &user)
func Create[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	const op errors.Op = "dbv2.Create"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Update writes value back by primary key.
//
// Returns CodeNotFound when the key is absent and CodeStaleVersion when a
// [WithVersion] guard matched zero rows.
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
//
// Example:
//
//	err := dbv2.Update(ctx, w, &user,
//	    dbv2.WithFieldMasks("name", "version"),
//	    dbv2.WithVersion(&observed))
func Update[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	const op errors.Op = "dbv2.Update"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// Delete removes the row identified by value's primary key.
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
//
// Example:
//
//	err := dbv2.Delete(ctx, w, &user)
func Delete[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	const op errors.Op = "dbv2.Delete"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}

// DeleteWhere removes every row of model type T matching where/args.
//
// Hooks and validation are not invoked; see [Writer.DeleteWhere].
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
//
// Example:
//
//	err := dbv2.DeleteWhere[KeyVersion](ctx, w, "key_id = ?", []any{keyID})
func DeleteWhere[T any](ctx context.Context, w Writer, where string, args []any, opt ...Option) error {
	const op errors.Op = "dbv2.DeleteWhere"
	return errors.New(ctx, op, errors.CodeNotImplemented, "phase 0: not implemented")
}
