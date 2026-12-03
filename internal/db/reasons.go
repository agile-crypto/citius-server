package db

import (
	stderrors "errors"

	"github.com/agile-crypto/citius-core/errors"
)

// Storage reasons.
//
// citius-core/errors keeps only codes whose meaning does not depend on the
// storage backend. SQL-specific detail is carried by these sentinels, attached
// to an error that carries a core code: callers branch on the code
// (errors.IsConflict, errors.IsFailedPrecondition), and on the reason with
// stderrors.Is when they need the detail. A reason is never a new errors.Code.
//
//	Sentinel                  Core code               Produced by
//	ErrStaleVersion           CodeConflict            CheckRows (guarded, 0 rows)
//	ErrSerializationFailure   CodeConflict            PostgreSQL 40001, SQLite BUSY/LOCKED
//	ErrDeadlock               CodeConflict            PostgreSQL 40P01
//	ErrForeignKeyViolated     CodeFailedPrecondition  gorm.ErrForeignKeyViolated, PostgreSQL 23503
//	ErrMultipleRecords        CodeInternal            reserved; no producer today
//	ErrRollbackFailed         the cause's code        a ROLLBACK that itself failed
var (
	// ErrStaleVersion: a version-guarded statement matched no row, because the
	// row was changed or removed concurrently. Re-read and retry.
	ErrStaleVersion = stderrors.New("db: stale version")

	// ErrSerializationFailure: the database aborted the transaction to keep it
	// serializable (PostgreSQL 40001), or SQLite could not obtain the writer lock
	// in time (BUSY, LOCKED). Retry the whole unit of work.
	ErrSerializationFailure = stderrors.New("db: serialization failure")

	// ErrDeadlock: the database detected a deadlock and aborted this
	// transaction (PostgreSQL 40P01). Retry the whole unit of work.
	ErrDeadlock = stderrors.New("db: deadlock")

	// ErrForeignKeyViolated: a write referenced a row that does not exist, or
	// removed one still referenced.
	ErrForeignKeyViolated = stderrors.New("db: foreign key violated")

	// ErrMultipleRecords: a single-row lookup matched more than one row. Reserved:
	// nothing produces it today.
	ErrMultipleRecords = stderrors.New("db: multiple records")

	// ErrRollbackFailed: a ROLLBACK or ROLLBACK TO SAVEPOINT itself failed, so the
	// undo is unconfirmed. It is joined to the error that ended the transaction,
	// whose code the result keeps.
	ErrRollbackFailed = stderrors.New("db: rollback failed")
)

// Class is the result of classifying an error: the core code it maps to, and
// the storage reason when there is one.
type Class struct {
	// Code is the backend-neutral meaning.
	Code errors.Code
	// Reason is one of the sentinels above, or nil for a generic meaning
	// (not found, already exists, unavailable, ...).
	Reason error
}
