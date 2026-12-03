package db

import (
	"context"
	"database/sql"

	"gorm.io/gorm"
)

// Dialect names the database dialect a [DB] runs on. It is what
// [Handle.Dialect] reports, for the portability rules of spec §5.2.
type Dialect int

const (
	DialectUnknown  Dialect = iota
	DialectPostgres         // PostgreSQL, from internal/db/postgres
	DialectSQLite           // SQLite, from internal/db/sqlite
)

// String returns the dialect name.
func (d Dialect) String() string {
	switch d {
	case DialectPostgres:
		return "postgres"
	case DialectSQLite:
		return "sqlite"
	default:
		return "unknown"
	}
}

// TxOptions is the part of a transaction's configuration a [Driver] acts on.
type TxOptions struct {
	// Isolation is the requested isolation level.
	Isolation IsolationLevel
	// ReadOnly reports whether the transaction must reject writes. It is true for
	// [WithReadOnly] and implied by [IsolationReadOnlyDeferrable].
	ReadOnly bool
}

// Driver is what a dialect package (internal/db/postgres, internal/db/sqlite)
// supplies to [New]: the GORM dialector and everything this package must not
// know about a dialect.
//
// Keeping dialects behind this interface is what keeps a database driver out of
// any binary that does not open that dialect: this package imports no driver,
// and a binary links a driver only by importing its dialect package.
type Driver interface {
	// Dialect names the dialect.
	Dialect() Dialect

	// Dialector is the GORM dialector to open.
	Dialector() gorm.Dialector

	// ClassifyError maps a driver error from the dialect's own vocabulary
	// (SQLSTATE, result codes) to a [Class]: a core code, and a storage reason
	// for the conditions that have one. It returns false when the error is not
	// one of the dialect's, so the next classification stage runs. GORM
	// sentinels, context and transport errors are classified by this package
	// before and after it.
	ClassifyError(err error) (Class, bool)

	// CheckTxOptions refuses options the dialect cannot honour, before any
	// transaction is opened, with CodeNotImplemented.
	CheckTxOptions(ctx context.Context, opts TxOptions) error

	// SQLTxOptions returns the options BEGIN is issued with.
	SQLTxOptions(opts TxOptions) *sql.TxOptions

	// AfterBegin runs on the transaction right after BEGIN, before the handler:
	// statements database/sql cannot express (DEFERRABLE) or read-only
	// enforcement the driver does not provide. Not called for savepoints.
	AfterBegin(ctx context.Context, tx *gorm.DB, opts TxOptions) error

	// BeforeEnd runs on the transaction right before COMMIT or ROLLBACK, to undo
	// connection-level state AfterBegin set. Not called for savepoints.
	BeforeEnd(ctx context.Context, tx *gorm.DB, opts TxOptions) error
}
