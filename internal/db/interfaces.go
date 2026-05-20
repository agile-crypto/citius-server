package db

import "context"

// TxHandler is executed inside a transaction by [Writer.DoTx].
// r and w are scoped to the transaction and must not be used after the handler returns.
// A non-nil return triggers rollback; nil triggers commit.
type TxHandler func(ctx context.Context, r Reader, w Writer) error

// Reader abstracts the read side of a DB handle.
// Repositories must depend on Reader, never on *gorm.DB directly.
type Reader interface {
	// LookupByID populates dest (pointer to a GORM model) by primary key.
	// Returns CodeNotFound if no row matches.
	//
	// Applicable options:
	//   - [WithTableName]   — override the GORM-derived table name.
	//   - [WithWhereClause] — append an extra WHERE predicate to the lookup.
	LookupByID(ctx context.Context, dest any, id string, opt ...Option) error

	// SearchWhere populates dest (pointer to a slice of GORM models) with all rows
	// matching where/args. Returns an empty slice (not an error) when nothing matches.
	//
	// Applicable options:
	//   - [WithTableName]   — override the GORM-derived table name.
	//   - [WithWhereClause] — append an additional WHERE predicate beyond the primary one.
	SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error
}

// Writer abstracts the write side of a DB handle.
// Repositories must depend on Writer, never on *gorm.DB directly.
type Writer interface {
	// Create inserts value into the database.
	// Execution order: BeforeWrite hook → VetForWrite (if implemented) → INSERT → AfterWrite hook → oplog INSERT.
	// Returns CodeAlreadyExists on a unique constraint violation.
	//
	// Applicable options:
	//   - [WithBeforeWrite]     — hook called before the INSERT; a non-nil return aborts the operation.
	//   - [WithAfterWrite]      — hook called after a successful INSERT.
	//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
	//   - [WithOperation]       - fills the given oplog operation. Cannot be used together with WithOplog.
	//   - [WithOplog]           — write a signed [OplogEntry] in the same transaction. Requires
	//   [WithOplogKeyID] and [WithBackend] or [WithMacFn] options to be provided for MAC computation.
	// Cannot be used together with WithOperation.
	//   - [WithDomain]          — set the oplog domain
	//   - [WithOplogKeyID]      — key ID to use for computing the oplog entry's MAC
	//   - [WithBackend]         — provider.Backend used to compute the oplog entry's MAC.
	// Cannot be used together with WithMacFn.
	//   - [WithMacFn]           — function to compute the oplog entry's MAC.
	// Cannot be used together with WithBackend.
	//   - [WithTableName]       — override the GORM-derived table name.
	Create(ctx context.Context, value any, opt ...Option) error

	// Update saves value to the database.
	// Execution order: BeforeWrite hook → VetForWrite (if implemented) → UPDATE → AfterWrite hook → oplog INSERT.
	// Returns CodeNotFound if no row matches (or the optional where clause excludes all rows).
	//
	// Applicable options:
	//   - [WithBeforeWrite]     — hook called before the UPDATE; a non-nil return aborts the operation.
	//   - [WithAfterWrite]      — hook called after a successful UPDATE.
	//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
	//   - [WithColumns]         — restrict the UPDATE to specific columns only.
	//   - [WithWhereClause]     — add extra predicates (e.g. an optimistic-lock version check).
	//   - [WithOperation]       - fills the given oplog operation. Cannot be used together with WithOplog.
	//   - [WithOplog]           — write a signed [OplogEntry] in the same transaction. Requires
	//   [WithOplogKeyID] and [WithBackend] or [WithMacFn] options to be provided for MAC computation.
	// Cannot be used together with WithOperation.
	//   - [WithDomain]          — set the oplog domain
	//   - [WithOplogKeyID]      — key ID to use for computing the oplog entry's MAC
	//   - [WithBackend]         — provider.Backend used to compute the oplog entry's MAC.
	// Cannot be used together with WithMacFn.
	//   - [WithMacFn]           — function to compute the oplog entry's MAC.
	// Cannot be used together with WithBackend.
	//   - [WithTableName]       — override the GORM-derived table name.
	Update(ctx context.Context, value any, opt ...Option) error

	// Delete removes the record identified by value's primary key.
	// Execution order: BeforeWrite hook → VetForWrite (if implemented) → DELETE → AfterWrite hook → oplog INSERT.
	// Returns CodeNotFound if no row matches.
	//
	// Applicable options:
	//   - [WithBeforeWrite]     — hook called before the DELETE; a non-nil return aborts the operation.
	//   - [WithAfterWrite]      — hook called after a successful DELETE.
	//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
	//   - [WithOperation]       - fills the given oplog operation. Cannot be used together with WithOplog.
	//   - [WithOplog]           — write a signed [OplogEntry] in the same transaction. Requires
	//   [WithOplogKeyID] and [WithBackend] or [WithMacFn] options to be provided for MAC computation.
	// Cannot be used together with WithOperation.
	//   - [WithDomain]          — set the oplog domain
	//   - [WithOplogKeyID]      — key ID to use for computing the oplog entry's MAC
	//   - [WithBackend]         — provider.Backend used to compute the oplog entry's MAC.
	// Cannot be used together with WithMacFn.
	//   - [WithMacFn]           — function to compute the oplog entry's MAC.
	// Cannot be used together with WithBackend.
	//   - [WithTableName]       — override the GORM-derived table name.
	Delete(ctx context.Context, value any, opt ...Option) error

	// DeleteWhere removes all records matching where/args.
	// model is an empty struct instance used by GORM for table name resolution.
	// Does not invoke BeforeWrite/AfterWrite hooks or VetForWrite.
	//
	// Applicable options:
	//   - [WithTableName] — override the GORM-derived table name.
	//   - [WithOperation]       - fills the given oplog operation. Cannot be used together with WithOplog.
	//   - [WithOplog]           — write a signed [OplogEntry] in the same transaction. Requires
	//   [WithOplogKeyID] and [WithBackend] or [WithMacFn] options to be provided for MAC computation.
	// Cannot be used together with WithOperation.
	//   - [WithDomain]          — set the oplog domain
	//   - [WithOplogKeyID]      — key ID to use for computing the oplog entry's MAC
	//   - [WithBackend]         — provider.Backend used to compute the oplog entry's MAC.
	// Cannot be used together with WithMacFn.
	//   - [WithMacFn]           — function to compute the oplog entry's MAC.
	// Cannot be used together with WithBackend.
	DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error

	// DoTx executes handler inside a retryable database transaction.
	// The [Reader] and [Writer] passed to handler are backed by the transaction-scoped
	// connection and must not be used after handler returns.
	// A non-nil return from handler triggers rollback; nil triggers commit.
	// On serializable or deadlock errors, DoTx retries the entire handler.
	//
	// Applicable options:
	//   - [WithRetryLimit] — maximum number of retry attempts (default: 3).
	//   - [WithBackoff]    — delay strategy between retries (default: [ConstBackoff] 20ms).
	DoTx(ctx context.Context, handler TxHandler, opt ...Option) error
}

// ReadWriter composes [Reader] and [Writer].
// Use for repositories that require both read and write access.
type ReadWriter interface {
	Reader
	Writer
}
