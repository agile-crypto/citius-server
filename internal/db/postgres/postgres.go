// Package postgres opens the storage layer (internal/db) on PostgreSQL.
//
// It is the only package that links the PostgreSQL driver (pgx, through
// gorm.io/driver/postgres): a binary that never imports it carries no
// PostgreSQL driver. It supplies the [db.Driver] for PostgreSQL: the SQLSTATE
// error vocabulary and the transaction statements database/sql cannot express.
package postgres

import (
	"context"
	"database/sql"
	stderrors "errors"
	"strings"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/db"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// Open opens a PostgreSQL database from a connection string and returns a ready
// [db.DB]. The DSN is used as given; TLS and its verification are the
// deployment's to configure (spec §3.2).
//
// Available options: those of [db.New].
func Open(ctx context.Context, dsn string, opt ...db.Option) (*db.DB, error) {
	return db.New(ctx, NewDriver(postgres.New(postgres.Config{DSN: dsn})), opt...)
}

// NewDriver returns the PostgreSQL [db.Driver] over dialector, for callers that
// build the dialector themselves (an existing *sql.DB, custom pgx config).
func NewDriver(dialector gorm.Dialector) db.Driver {
	return driver{dialector: dialector}
}

type driver struct {
	dialector gorm.Dialector
}

func (driver) Dialect() db.Dialect { return db.DialectPostgres }

func (d driver) Dialector() gorm.Dialector { return d.dialector }

// ClassifyError reads the SQLSTATE through the structural interface
// { SQLState() string }, which pgx's *pgconn.PgError satisfies, so this package
// names no pgx type.
func (driver) ClassifyError(err error) errors.Code {
	var stater interface{ SQLState() string }
	if !stderrors.As(err, &stater) {
		return errors.CodeUnknown
	}
	return classifySQLState(stater.SQLState())
}

// CheckTxOptions accepts every isolation level: PostgreSQL provides them all.
func (driver) CheckTxOptions(context.Context, db.TxOptions) error { return nil }

// SQLTxOptions passes the isolation level and read-only flag to BEGIN, where
// PostgreSQL enforces both.
func (driver) SQLTxOptions(opts db.TxOptions) *sql.TxOptions {
	return &sql.TxOptions{Isolation: opts.Isolation.SQLIsolationLevel(), ReadOnly: opts.ReadOnly}
}

// AfterBegin emits SET TRANSACTION for [db.IsolationReadOnlyDeferrable].
// database/sql cannot express DEFERRABLE, and PostgreSQL requires it before the
// transaction's first query, which is where this runs.
func (driver) AfterBegin(_ context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if opts.Isolation != db.IsolationReadOnlyDeferrable {
		return nil
	}
	return tx.Exec("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE").Error
}

// BeforeEnd has nothing to undo: every transaction setting ends with the
// transaction.
func (driver) BeforeEnd(context.Context, *gorm.DB, db.TxOptions) error { return nil }

// classifySQLState maps a PostgreSQL SQLSTATE to a domain code. Unlisted states
// fall back to their class (the first two characters) where the class alone is
// unambiguous.
func classifySQLState(state string) errors.Code {
	switch state {
	case "23505": // unique_violation
		return errors.CodeAlreadyExists
	case "23503": // foreign_key_violation
		return errors.CodeForeignKeyViolated
	case "23502", "23514": // not_null_violation, check_violation
		return errors.CodeInvalidArgument
	case "25006": // read_only_sql_transaction: a write in a WithReadOnly transaction
		return errors.CodeInvalidArgument
	case "40001": // serialization_failure
		return errors.CodeSerializationFailure
	case "40P01": // deadlock_detected
		return errors.CodeDeadlock
	case "57P01", "57P02", "57P03": // admin_shutdown, crash_shutdown, cannot_connect_now
		return errors.CodeUnavailable
	}

	switch {
	case strings.HasPrefix(state, "08"): // connection exception
		return errors.CodeUnavailable
	case strings.HasPrefix(state, "53"): // insufficient resources (incl. 53100 disk full)
		return errors.CodeDataLoss
	case strings.HasPrefix(state, "58"): // system error (incl. 58030 io_error)
		return errors.CodeDataLoss
	case strings.HasPrefix(state, "XX"): // internal error (incl. XX001 data_corrupted)
		return errors.CodeDataLoss
	}
	return errors.CodeUnknown
}
