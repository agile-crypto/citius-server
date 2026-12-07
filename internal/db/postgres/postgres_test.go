package postgres

import (
	"context"
	stderrors "errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
)

// SQLSTATE translation, with fabricated *pgconn.PgError values: it needs the
// driver package but not a live server.
func TestClassifyError_SQLSTATE(t *testing.T) {
	tests := []struct {
		state  string
		code   errors.Code
		reason error
	}{
		{"23505", errors.CodeAlreadyExists, nil},
		{"23503", errors.CodeFailedPrecondition, db.ErrForeignKeyViolated},
		{"23502", errors.CodeInvalidArgument, nil},
		{"23514", errors.CodeInvalidArgument, nil},
		{"25006", errors.CodeInvalidArgument, nil},
		{"40001", errors.CodeConflict, db.ErrSerializationFailure},
		{"40P01", errors.CodeConflict, db.ErrDeadlock},
		{"57P01", errors.CodeUnavailable, nil},
		{"08006", errors.CodeUnavailable, nil},
		{"53100", errors.CodeDataLoss, nil},
		{"58030", errors.CodeDataLoss, nil},
		{"XX001", errors.CodeDataLoss, nil},
	}
	d := NewDriver(nil)
	for _, tc := range tests {
		t.Run(tc.state, func(t *testing.T) {
			class, ok := d.ClassifyError(&pgconn.PgError{Code: tc.state, Message: "fabricated"})
			require.True(t, ok)
			require.Equal(t, tc.code, class.Code)
			require.Equal(t, tc.reason, class.Reason)
		})
	}

	_, ok := d.ClassifyError(&pgconn.PgError{Code: "42P01"}) // undefined_table: not in the vocabulary
	require.False(t, ok)
}

// [PG] A real deadlock, through the layer: two transactions lock two rows in
// opposite order. The loser's error is CodeConflict with ErrDeadlock, reads
// "...: db: deadlock: <driver text>", and still unwraps to the pgx error.
func TestExecute_RealDeadlock(t *testing.T) {
	if os.Getenv("POSTGRES") != "1" {
		t.Skip("POSTGRES is not 1: skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	dsn := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		env("PGHOST", "127.0.0.1"), env("PGPORT", "5433"), env("PGUSER", "citius"),
		env("PGPASSWORD", "citius"), env("PGDATABASE", "citius_test"))
	h, err := Open(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	g := h.Underlying() // gorm-classic: schema arrangement
	require.NoError(t, g.Exec("DROP TABLE IF EXISTS pg_deadlock_test").Error)
	require.NoError(t, g.Exec("CREATE TABLE pg_deadlock_test (id int PRIMARY KEY, v int)").Error)
	t.Cleanup(func() { _ = g.Exec("DROP TABLE IF EXISTS pg_deadlock_test").Error })
	require.NoError(t, g.Exec("INSERT INTO pg_deadlock_test VALUES (1, 0), (2, 0)").Error)

	locked := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			first, second := i+1, 2-i
			errs <- h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
				return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
					if err := g.WithContext(ctx).Exec("UPDATE pg_deadlock_test SET v = v + 1 WHERE id = ?", first).Error; err != nil { // gorm-classic: no model
						return err
					}
					close(locked[i])
					<-locked[1-i]
					return g.WithContext(ctx).Exec("UPDATE pg_deadlock_test SET v = v + 1 WHERE id = ?", second).Error // gorm-classic: no model
				})
			}, db.WithRetryable(func(error) bool { return false })) // surface the conflict itself, not retry exhaustion
		}(i)
	}

	var deadlock error
	for range 2 {
		if err := <-errs; err != nil {
			deadlock = err
		}
	}
	require.Error(t, deadlock, "one transaction must lose the deadlock")
	require.True(t, errors.IsConflict(deadlock), "got %v", deadlock)
	require.ErrorIs(t, deadlock, db.ErrDeadlock)
	require.Contains(t, deadlock.Error(), "db: deadlock: ")

	var pgErr *pgconn.PgError
	require.True(t, stderrors.As(deadlock, &pgErr), "the driver error stays reachable")
	require.Equal(t, "40P01", pgErr.Code)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Only errors carrying a SQLSTATE are read, so another dialect's codes can
// never be read as SQLSTATE. A SQLite result code (BUSY, here) is declined;
// sqliteError stands in for go-sqlite3's error so this package links no SQLite
// driver.
func TestClassifyError_OnlyReadsSQLSTATE(t *testing.T) {
	d := NewDriver(nil)
	_, ok := d.ClassifyError(sqliteError{code: 5})
	require.False(t, ok)
	_, ok = d.ClassifyError(stderrors.New("database is locked"))
	require.False(t, ok)
}

func TestDriver_TxOptions(t *testing.T) {
	d := NewDriver(nil)
	require.Equal(t, "postgres", d.Dialect())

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

// sqliteError mimics go-sqlite3's sqlite3.Error: a result code, no SQLSTATE.
type sqliteError struct{ code int }

func (e sqliteError) Error() string { return fmt.Sprintf("sqlite3: result code %d", e.code) }
