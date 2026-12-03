package sqlite

import (
	"context"
	"database/sql"
	stderrors "errors"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-server/internal/db"
)

func TestClassifyError_ResultCodes(t *testing.T) {
	tests := []struct {
		name   string
		code   sqlite3.ErrNo
		want   errors.Code
		reason error
	}{
		{"BUSY", sqlite3.ErrBusy, errors.CodeConflict, db.ErrSerializationFailure},
		{"LOCKED", sqlite3.ErrLocked, errors.CodeConflict, db.ErrSerializationFailure},
		{"CORRUPT", sqlite3.ErrCorrupt, errors.CodeDataLoss, nil},
		{"NOTADB", sqlite3.ErrNotADB, errors.CodeDataLoss, nil},
		{"IOERR", sqlite3.ErrIoErr, errors.CodeDataLoss, nil},
		{"FULL", sqlite3.ErrFull, errors.CodeDataLoss, nil},
		{"READONLY", sqlite3.ErrReadonly, errors.CodeInvalidArgument, nil},
		{"CONSTRAINT", sqlite3.ErrConstraint, errors.CodeInvalidArgument, nil},
	}
	d := NewDriver(nil)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, ok := d.ClassifyError(sqlite3.Error{Code: tc.code})
			require.True(t, ok)
			require.Equal(t, tc.want, class.Code)
			require.Equal(t, tc.reason, class.Reason)
		})
	}

	_, ok := d.ClassifyError(sqlite3.Error{Code: sqlite3.ErrMisuse})
	require.False(t, ok, "MISUSE is not in the vocabulary")
}

// Only SQLite errors are read: a PostgreSQL serialization failure is not
// mistaken for anything here, and the message alone does not classify.
func TestClassifyError_OnlyReadsResultCodes(t *testing.T) {
	d := NewDriver(nil)
	_, ok := d.ClassifyError(&pgconn.PgError{Code: "40001"})
	require.False(t, ok)
	_, ok = d.ClassifyError(stderrors.New("database is locked"))
	require.False(t, ok)
}

// A real BUSY reaches the classifier as a sqlite3.Error with its code intact.
// Asserting only on fabricated values would keep passing if the driver stopped
// handing back that type: this provokes one.
//
// The holder takes the write lock at BEGIN (_txlock=immediate) and the second
// writer does not wait (_busy_timeout=0).
func TestClassifyError_RealBusy(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "busy.db") + "?_busy_timeout=0&_txlock=immediate"

	holder, err := Open(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	require.NoError(t, holder.Underlying().Exec("CREATE TABLE t (id TEXT PRIMARY KEY)").Error)

	other, err := Open(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })

	tx := holder.Underlying().Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, tx.Exec("INSERT INTO t VALUES ('a')").Error)

	busy := other.Underlying().Exec("INSERT INTO t VALUES ('b')").Error
	require.Error(t, busy, "the second writer must be refused while the first holds the lock")

	var sqliteErr sqlite3.Error
	require.True(t, stderrors.As(busy, &sqliteErr), "the driver's own error type must reach the layer, got %T", busy)
	require.Equal(t, sqlite3.ErrBusy, sqliteErr.Code)
	class, ok := NewDriver(nil).ClassifyError(busy)
	require.True(t, ok)
	require.Equal(t, errors.CodeConflict, class.Code)

	// And through the layer: Execute translates it to a retryable conflict, with
	// the reason and the driver's own error both reachable.
	err = other.Execute(ctx, func(g *gorm.DB) error { return g.Exec("INSERT INTO t VALUES ('c')").Error })
	require.True(t, errors.IsConflict(err), "got %v", err)
	require.ErrorIs(t, err, db.ErrSerializationFailure)
	require.True(t, stderrors.As(err, &sqliteErr), "the driver error stays reachable")
}

func TestDriver_TxOptions(t *testing.T) {
	d := NewDriver(nil)
	require.Equal(t, db.DialectSQLite, d.Dialect())

	for _, tc := range []struct {
		level db.IsolationLevel
		ok    bool
	}{
		{db.IsolationDefault, true},
		{db.IsolationSerializable, true},
		{db.IsolationReadCommitted, false},
		{db.IsolationRepeatableRead, false},
		{db.IsolationReadOnlyDeferrable, false},
	} {
		err := d.CheckTxOptions(context.Background(), db.TxOptions{Isolation: tc.level})
		if tc.ok {
			require.NoError(t, err)
		} else {
			require.True(t, errors.IsNotImplemented(err), "level %d: got %v", tc.level, err)
		}
	}

	require.Equal(t, &sql.TxOptions{}, d.SQLTxOptions(db.TxOptions{ReadOnly: true}),
		"the driver ignores isolation and read-only; query_only enforces it instead")
}
