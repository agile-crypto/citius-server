package postgres

// [PG] integration tests: the PostgreSQL behaviour of citius-core's storage
// layer, which citius-core cannot test because it does not link pgx. They run
// against the shared test instance (postgres.sh) and are skipped unless
// POSTGRES=1.

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-core/sqlstore/db"
	"github.com/agile-crypto/citius-core/timestamp/v1"
)

// account is the table these tests write. Its time columns use the core
// timestamp type, so the column-type check below covers what the store
// messages use.
type account struct {
	ID         string               `gorm:"column:id;primaryKey"`
	Email      string               `gorm:"not null"`
	CreateTime *timestamp.Timestamp `gorm:"not null;autoCreateTime"`
	UpdateTime *timestamp.Timestamp `gorm:"not null;autoUpdateTime"`
}

func (account) TableName() string { return "pg_integration_accounts" }

// postgresDSN builds the connection string from the standard libpq variables,
// with defaults matching postgres.sh.
func postgresDSN() string {
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		env("PGHOST", "127.0.0.1"), env("PGPORT", "5433"), env("PGUSER", "citius"),
		env("PGPASSWORD", "citius"), env("PGDATABASE", "citius_test"))
}

// openPostgres opens the test instance with a fresh accounts table, or skips
// the test when POSTGRES is not 1.
func openPostgres(t *testing.T, opt ...db.Option) (*db.DB, *gorm.DB) {
	t.Helper()
	if os.Getenv("POSTGRES") != "1" {
		t.Skip("POSTGRES is not 1: skipping PostgreSQL integration test")
	}
	h, err := Open(context.Background(), postgresDSN(), opt...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })

	g := h.Underlying() // gorm-classic: schema arrangement
	require.NoError(t, g.Migrator().DropTable(&account{}))
	require.NoError(t, g.AutoMigrate(&account{}))
	t.Cleanup(func() { _ = g.Migrator().DropTable(&account{}) })
	return h, g
}

func mustCreateAccount(t *testing.T, ctx context.Context, g *gorm.DB, id string) {
	t.Helper()
	require.NoError(t, gorm.G[account](g).Create(ctx, &account{ID: id, Email: id + "@example.com"}))
}

func readAccount(t *testing.T, ctx context.Context, g *gorm.DB, id string) account {
	t.Helper()
	a, err := gorm.G[account](g).Where("id = ?", id).Take(ctx)
	require.NoError(t, err)
	return a
}

func countAccounts(t *testing.T, ctx context.Context, g *gorm.DB) int64 {
	t.Helper()
	n, err := gorm.G[account](g).Count(ctx, "*")
	require.NoError(t, err)
	return n
}

// showSetting reads a transaction setting from inside the transaction.
func showSetting(t *testing.T, ctx context.Context, h db.Handle, name string) string {
	t.Helper()
	var v string
	require.NoError(t, h.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
		return g.WithContext(ctx).Raw("SELECT current_setting(?)", name).Scan(&v).Error // gorm-classic: no model
	}))
	return v
}

// [PG] Open on an unreachable server is CodeUnavailable.
func TestOpen_Unreachable_Unavailable(t *testing.T) {
	if os.Getenv("POSTGRES") != "1" {
		t.Skip("POSTGRES is not 1: skipping PostgreSQL integration test")
	}
	_, err := Open(context.Background(),
		"host=127.0.0.1 port=1 user=citius password=citius dbname=citius_test sslmode=disable connect_timeout=1")
	require.True(t, errors.IsUnavailable(err), "got %v", err)
}

// [PG] Time columns of the core timestamp type map to timestamptz, so a range
// filter compares instants whatever zone its argument carries.
func TestTimestamp_ColumnIsTimestamptz(t *testing.T) {
	ctx := context.Background()
	_, g := openPostgres(t)

	var colType string
	require.NoError(t, g.WithContext(ctx).Raw( // gorm-classic: no model
		`SELECT data_type FROM information_schema.columns WHERE table_name = ? AND column_name = ?`,
		account{}.TableName(), "create_time").Scan(&colType).Error)
	require.Equal(t, "timestamp with time zone", colType)

	mustCreateAccount(t, ctx, g, "a")
	got := readAccount(t, ctx, g, "a")
	require.False(t, got.CreateTime.IsZero())
	require.Equal(t, got.CreateTime.AsTime(), got.UpdateTime.AsTime(), "on insert, update_time = create_time")

	paris, err := time.LoadLocation("Europe/Paris")
	require.NoError(t, err)
	after := got.CreateTime.AsTime().Add(-time.Hour).In(paris)
	n, err := gorm.G[account](g).Where("create_time > ?", after).Count(ctx, "*")
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "a non-UTC argument still compares instants")
}

// [PG] A write in a read-only transaction fails as CodeInvalidArgument, and the
// pooled connection accepts writes again afterwards.
func TestDoTx_WithReadOnly_RejectsWrites(t *testing.T) {
	ctx := context.Background()
	h, g := openPostgres(t, db.WithMaxOpenConns(1)) // one connection: the next user reuses it
	mustCreateAccount(t, ctx, g, "a")

	err := h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
			if _, err := gorm.G[account](g).Where("id = ?", "a").Take(ctx); err != nil {
				return err // reads still work
			}
			return gorm.G[account](g).Create(ctx, &account{ID: "b", Email: "b@example.com"})
		})
	}, db.WithReadOnly(), db.WithRetryLimit(0))
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
	require.EqualValues(t, 1, countAccounts(t, ctx, g), "no write may reach the database")

	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
			return gorm.G[account](g).Create(ctx, &account{ID: "c", Email: "c@example.com"})
		})
	}))
}

// [PG] The requested isolation level is in effect from the first statement.
func TestDoTx_WithTxIsolation_Applied(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		level db.IsolationLevel
		want  string
	}{
		{db.IsolationDefault, "read committed"},
		{db.IsolationReadCommitted, "read committed"},
		{db.IsolationRepeatableRead, "repeatable read"},
		{db.IsolationSerializable, "serializable"},
	}
	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			h, _ := openPostgres(t)
			require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
				require.Equal(t, tc.want, showSetting(t, ctx, tx, "transaction_isolation"))
				return nil
			}, db.WithTxIsolation(tc.level)))
		})
	}
}

// [PG] READ ONLY DEFERRABLE is serializable, read-only and deferrable.
func TestDoTx_ReadOnlyDeferrable_SetsDeferrable(t *testing.T) {
	ctx := context.Background()
	h, _ := openPostgres(t)
	require.NoError(t, h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
		require.Equal(t, "serializable", showSetting(t, ctx, tx, "transaction_isolation"))
		require.Equal(t, "on", showSetting(t, ctx, tx, "transaction_read_only"))
		require.Equal(t, "on", showSetting(t, ctx, tx, "transaction_deferrable"))
		return nil
	}, db.WithTxIsolation(db.IsolationReadOnlyDeferrable)))
}

// [PG] Two serializable transactions with a write skew: one is aborted with
// 40001 (CodeConflict, retried by DoTx), and both writes land.
func TestDoTx_Serializable_RetriesOn40001(t *testing.T) {
	ctx := context.Background()
	h, g := openPostgres(t)
	mustCreateAccount(t, ctx, g, "a")
	mustCreateAccount(t, ctx, g, "b")
	ids := [2]string{"a", "b"}
	read := [2]chan struct{}{make(chan struct{}), make(chan struct{})}

	var (
		wg       sync.WaitGroup
		errs     [2]error
		attempts [2]int
	)
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mine, theirs := ids[i], ids[1-i]
			errs[i] = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
				attempts[i]++
				return tx.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
					if _, err := gorm.G[account](g).Where("id = ?", theirs).Take(ctx); err != nil {
						return err
					}
					if attempts[i] == 1 {
						close(read[i])
						<-read[1-i]
					}
					res := g.WithContext(ctx).Model(&account{}).Where("id = ?", mine).
						Updates(map[string]any{"email": fmt.Sprintf("skew-%d@example.com", i)})
					return db.CheckRows(ctx, res, false)
				})
			}, db.WithTxIsolation(db.IsolationSerializable), db.WithRetryLimit(5),
				db.WithBackoff(db.ConstBackoff{Wait: 5 * time.Millisecond}))
		}(i)
	}
	wg.Wait()

	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Greater(t, attempts[0]+attempts[1], 2, "one transaction must have been retried")
	for i, id := range ids {
		require.Equal(t, fmt.Sprintf("skew-%d@example.com", i), readAccount(t, ctx, g, id).Email)
	}
}

// [PG] A guarded update that matches no row is CodeStaleVersion, which DoTx
// retries by default; an unguarded one is CodeNotFound.
func TestCheckRows_OnPostgres(t *testing.T) {
	ctx := context.Background()
	h, g := openPostgres(t)
	mustCreateAccount(t, ctx, g, "a")

	update := func(guarded bool) error {
		return h.Execute(ctx, func(ctx context.Context, g *gorm.DB) error {
			res := g.WithContext(ctx).Model(&account{}).Where("id = ?", "missing").
				Updates(map[string]any{"email": "x@example.com"})
			return db.CheckRows(ctx, res, guarded)
		})
	}
	require.True(t, errors.IsStaleVersion(update(true)))
	require.True(t, errors.IsNotFound(update(false)))
}
