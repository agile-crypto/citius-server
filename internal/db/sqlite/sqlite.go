// Package sqlite opens the storage layer (internal/db) on SQLite.
//
// It is the only package that links the SQLite driver (mattn/go-sqlite3,
// through gorm.io/driver/sqlite, which requires cgo): a binary that never
// imports it carries no SQLite driver. It supplies the [db.Driver] for SQLite:
// the result-code error vocabulary, the isolation levels SQLite provides, and
// read-only enforcement the driver does not.
//
// The production configuration of spec §3.2 (pragmas, process lock) belongs
// here.
package sqlite

import (
	"context"
	"database/sql"
	stderrors "errors"

	"github.com/mattn/go-sqlite3"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-server/internal/db"
)

// Open opens a SQLite database from a file DSN and returns a ready [db.DB].
//
// Available options: those of [db.New].
func Open(ctx context.Context, dsn string, opt ...db.Option) (*db.DB, error) {
	return db.New(ctx, NewDriver(sqlite.New(sqlite.Config{DSN: dsn})), opt...)
}

// NewDriver returns the SQLite [db.Driver] over dialector, for callers that build
// the dialector themselves (an existing *sql.DB, a wrapped driver name).
func NewDriver(dialector gorm.Dialector) db.Driver {
	return driver{dialector: dialector}
}

type driver struct {
	dialector gorm.Dialector
}

func (driver) Dialect() db.Dialect { return db.DialectSQLite }

func (d driver) Dialector() gorm.Dialector { return d.dialector }

// ClassifyError reads the result code from mattn/go-sqlite3's sqlite3.Error,
// which exposes it as a struct field with no accessor, so the type is named
// here: the one place in the codebase that does. It returns false for an error
// that is not a sqlite3.Error, or a result code outside the vocabulary.
func (driver) ClassifyError(err error) (db.Class, bool) {
	var sqliteErr sqlite3.Error
	if !stderrors.As(err, &sqliteErr) {
		return db.Class{}, false
	}
	return classifyResultCode(sqliteErr.Code)
}

// CheckTxOptions accepts only the isolation levels SQLite provides. Its driver
// accepts every sql.IsolationLevel while implementing only serializable
// behaviour, so a silently dropped level would leave a caller believing a
// guarantee was in force.
func (driver) CheckTxOptions(ctx context.Context, opts db.TxOptions) error {
	switch opts.Isolation {
	case db.IsolationDefault, db.IsolationSerializable:
		return nil
	default:
		return errors.New(ctx, "sqlite.(driver).CheckTxOptions", errors.CodeNotImplemented,
			"isolation level %d is not supported by SQLite", opts.Isolation)
	}
}

// SQLTxOptions returns empty options: the SQLite driver ignores the isolation
// level and the read-only flag, so read-only is enforced in AfterBegin instead.
func (driver) SQLTxOptions(db.TxOptions) *sql.TxOptions { return &sql.TxOptions{} }

// AfterBegin enforces read-only with PRAGMA query_only. The driver accepts a
// read-only transaction and then executes writes in it.
func (driver) AfterBegin(_ context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if !opts.ReadOnly {
		return nil
	}
	return tx.Exec("PRAGMA query_only = ON").Error
}

// BeforeEnd clears query_only before COMMIT or ROLLBACK. The pragma belongs to
// the connection, not to the transaction, so leaving it set would make the
// pooled connection read-only for its next user. PRAGMA is not transactional
// in SQLite, so it runs while the transaction is still open.
func (driver) BeforeEnd(_ context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if !opts.ReadOnly {
		return nil
	}
	return tx.Exec("PRAGMA query_only = OFF").Error
}

// classifyResultCode maps a SQLite primary result code to a [db.Class].
//
// BUSY and LOCKED are SQLite's form of write contention: it serializes writers
// with a database-level lock, where PostgreSQL would report 40001 or 40P01. They
// map onto CodeConflict with [db.ErrSerializationFailure], so the retry loop
// means the same thing on both dialects. With busy_timeout and immediate
// transactions, BUSY means the writer lock was not obtained in time, and
// retrying the unit of work with backoff is the right response.
//
// The codes matched are primary result codes. The extended codes SQLite layers
// on top (SQLITE_BUSY_SNAPSHOT and the rest) refine the reason without changing
// what the caller should do, so they are not distinguished.
func classifyResultCode(code sqlite3.ErrNo) (db.Class, bool) {
	switch code {
	case sqlite3.ErrBusy, sqlite3.ErrLocked:
		return db.Class{Code: errors.CodeConflict, Reason: db.ErrSerializationFailure}, true
	case sqlite3.ErrCorrupt, sqlite3.ErrNotADB, sqlite3.ErrIoErr, sqlite3.ErrFull:
		// Corruption, an unreadable file, an I/O failure or a full disk: the same
		// family PostgreSQL reports as class 53, 58 and XX.
		return db.Class{Code: errors.CodeDataLoss}, true
	case sqlite3.ErrReadonly:
		// A write in a WithReadOnly transaction (query_only), the SQLite form of
		// PostgreSQL's 25006.
		return db.Class{Code: errors.CodeInvalidArgument}, true
	case sqlite3.ErrConstraint:
		// Reached only when TranslateError did not fold the constraint onto a GORM
		// sentinel: a CHECK or NOT NULL violation rather than a unique or foreign
		// key one.
		return db.Class{Code: errors.CodeInvalidArgument}, true
	}
	return db.Class{}, false
}
