package postgres

import (
	"context"
	stderrors "errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/db"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// SQLSTATE translation, with fabricated *pgconn.PgError values: it needs the
// driver package but not a live server.
func TestClassifyError_SQLSTATE(t *testing.T) {
	tests := []struct {
		state string
		want  errors.Code
	}{
		{"23505", errors.CodeAlreadyExists},
		{"23503", errors.CodeForeignKeyViolated},
		{"23502", errors.CodeInvalidArgument},
		{"23514", errors.CodeInvalidArgument},
		{"25006", errors.CodeInvalidArgument},
		{"40001", errors.CodeSerializationFailure},
		{"40P01", errors.CodeDeadlock},
		{"57P01", errors.CodeUnavailable},
		{"08006", errors.CodeUnavailable},
		{"53100", errors.CodeDataLoss},
		{"58030", errors.CodeDataLoss},
		{"XX001", errors.CodeDataLoss},
		{"42P01", errors.CodeUnknown}, // undefined_table: not in the vocabulary
	}
	d := NewDriver(nil)
	for _, tc := range tests {
		t.Run(tc.state, func(t *testing.T) {
			err := &pgconn.PgError{Code: tc.state, Message: "fabricated"}
			require.Equal(t, tc.want, d.ClassifyError(err))
		})
	}
}

// Only PostgreSQL errors are read: an error that is not a *pgconn.PgError is
// CodeUnknown, so another dialect's codes can never be read as SQLSTATE.
// SQLite BUSY, a retryable serialization failure on SQLite, must not be.
func TestClassifyError_OnlyReadsSQLSTATE(t *testing.T) {
	d := NewDriver(nil)
	require.Equal(t, errors.CodeUnknown, d.ClassifyError(sqlite3.Error{Code: sqlite3.ErrBusy}))
	require.Equal(t, errors.CodeUnknown, d.ClassifyError(stderrors.New("database is locked")))
}

func TestDriver_TxOptions(t *testing.T) {
	d := NewDriver(nil)
	require.Equal(t, db.DialectPostgres, d.Dialect())

	for _, level := range []db.IsolationLevel{
		db.IsolationDefault, db.IsolationReadCommitted, db.IsolationRepeatableRead,
		db.IsolationSerializable, db.IsolationReadOnlyDeferrable,
	} {
		require.NoError(t, d.CheckTxOptions(context.Background(), db.TxOptions{Isolation: level}),
			"PostgreSQL provides every isolation level")
	}

	o := d.SQLTxOptions(db.TxOptions{Isolation: db.IsolationSerializable, ReadOnly: true})
	require.True(t, o.ReadOnly, "read-only reaches BEGIN, where PostgreSQL enforces it")
	require.Equal(t, db.IsolationSerializable.SQLIsolationLevel(), o.Isolation)
}
