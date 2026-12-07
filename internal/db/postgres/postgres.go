// Package postgres opens the SQL storage layer of citius-core
// (github.com/agile-crypto/citius-core/sqlstore/db) on PostgreSQL.
//
// It lives in citius-server rather than citius-core so that citius-core never
// links pgx: only Mode 1 (the centralised server) stores in PostgreSQL.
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

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
)

// Open opens a PostgreSQL database from a connection string and returns a ready
// [db.DB]. The DSN is used as given; TLS and its verification are the
// deployment's to configure (citius-core spec v3 §3.2).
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

// Name is the dialect name the PostgreSQL driver reports through Dialect.
const Name = "postgres"

func (driver) Dialect() string { return Name }

func (d driver) Dialector() gorm.Dialector { return d.dialector }

// ClassifyError reads the SQLSTATE through the structural interface
// { SQLState() string }, which pgx's *pgconn.PgError satisfies, so this package
// names no pgx type. It returns false for an error that carries no SQLSTATE, or
// one outside the vocabulary.
func (driver) ClassifyError(err error) (db.Class, bool) {
	var stater interface{ SQLState() string }
	if !stderrors.As(err, &stater) {
		return db.Class{}, false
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
func (driver) AfterBegin(ctx context.Context, tx *gorm.DB, opts db.TxOptions) error {
	if opts.Isolation != db.IsolationReadOnlyDeferrable {
		return nil
	}
	return tx.WithContext(ctx).Exec("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE").Error // gorm-classic: no model
}

// BeforeEnd has nothing to undo: every transaction setting ends with the
// transaction.
func (driver) BeforeEnd(context.Context, *gorm.DB, db.TxOptions) error { return nil }

// classifySQLState maps a PostgreSQL SQLSTATE to a [db.Class]: a core code,
// and a storage reason for the conditions that have one. Unlisted states fall
// back to their class (the first two characters) where the class alone is
// unambiguous; anything else returns false.
func classifySQLState(state string) (db.Class, bool) {
	switch state {
	case "23505": // unique_violation
		return db.Class{Code: errors.CodeAlreadyExists}, true
	case "23503": // foreign_key_violation
		return db.Class{Code: errors.CodeFailedPrecondition, Reason: db.ErrForeignKeyViolated}, true
	case "23502", "23514": // not_null_violation, check_violation
		return db.Class{Code: errors.CodeInvalidArgument}, true
	case "25006": // read_only_sql_transaction: a write in a WithReadOnly transaction
		return db.Class{Code: errors.CodeInvalidArgument}, true
	case "40001": // serialization_failure
		return db.Class{Code: errors.CodeConflict, Reason: db.ErrSerializationFailure}, true
	case "40P01": // deadlock_detected
		return db.Class{Code: errors.CodeConflict, Reason: db.ErrDeadlock}, true
	case "57P01", "57P02", "57P03": // admin_shutdown, crash_shutdown, cannot_connect_now
		return db.Class{Code: errors.CodeUnavailable}, true
	}

	switch {
	case strings.HasPrefix(state, "08"): // connection exception
		return db.Class{Code: errors.CodeUnavailable}, true
	case strings.HasPrefix(state, "53"): // insufficient resources (incl. 53100 disk full)
		return db.Class{Code: errors.CodeDataLoss}, true
	case strings.HasPrefix(state, "58"): // system error (incl. 58030 io_error)
		return db.Class{Code: errors.CodeDataLoss}, true
	case strings.HasPrefix(state, "XX"): // internal error (incl. XX001 data_corrupted)
		return db.Class{Code: errors.CodeDataLoss}, true
	}
	return db.Class{}, false
}
