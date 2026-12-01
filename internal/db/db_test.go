package db

// Construction, Execute, DoTx and Now.
//
// Arrangement and raw assertions go straight to GORM (the g handle returned by
// setupDB); the act step goes through the layer.

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// unreachablePostgres returns a dialector for a port nothing listens on.
func unreachablePostgres(t *testing.T) gorm.Dialector {
	t.Helper()
	return postgres.New(postgres.Config{
		DSN: "host=127.0.0.1 port=1 user=nobody password=nobody dbname=nothing sslmode=disable connect_timeout=2",
	})
}

// retryableErr builds an error the default classifier retries, so a handler can
// simulate a lost race without provoking a real one.
func retryableErr() error {
	return errors.New(context.Background(), "db.test", errors.CodeSerializationFailure,
		"simulated serialization failure")
}

// create inserts v through the layer.
func create(ctx context.Context, h Handle, v any) error {
	return h.Execute(ctx, func(tx *gorm.DB) error { return tx.Create(v).Error })
}

// lookupUser reads a user by id through the layer.
func lookupUser(ctx context.Context, h Handle, id string) (*User, error) {
	var u User
	err := h.Execute(ctx, func(tx *gorm.DB) error { return tx.Take(&u, "public_id = ?", id).Error })
	return &u, err
}

func userExists(t *testing.T, g *gorm.DB, id string) bool {
	t.Helper()
	var n int64
	require.NoError(t, g.Model(&User{}).Where("public_id = ?", id).Count(&n).Error)
	return n > 0
}

// showSetting reads a PostgreSQL run-time setting on h's connection.
func showSetting(t *testing.T, ctx context.Context, h Handle, name string) string {
	t.Helper()
	var value string
	require.NoError(t, h.Execute(ctx, func(tx *gorm.DB) error {
		return tx.Raw("SHOW " + name).Scan(&value).Error
	}))
	return value
}

// ---------------------------------------------------------------------------
// Construction and lifecycle
// ---------------------------------------------------------------------------

func TestNew_Success(t *testing.T) {
	db, err := New(context.Background(), sqlite.Open(testDBPath(t, "")))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	require.Equal(t, DialectSQLite, db.Dialect())
	require.False(t, db.IsTx())
}

// An undialable dialector yields CodeUnavailable and a nil *DB, so a caller can
// never hold a handle that was never live.
func TestNew_UnreachableTarget_Unavailable(t *testing.T) {
	db, err := New(context.Background(), unreachablePostgres(t))

	require.Error(t, err)
	require.Nil(t, db)
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
}

func TestNew_NilDialector_InvalidArgument(t *testing.T) {
	db, err := New(context.Background(), nil)

	require.Error(t, err)
	require.Nil(t, db)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

// The pool settings reach sql.DB, not merely the option struct.
func TestNew_AppliesPoolConfiguration(t *testing.T) {
	db, _ := setupDB(t, WithMaxOpenConns(7))

	sqlDB, err := db.underlying.DB()
	require.NoError(t, err)
	require.Equal(t, 7, sqlDB.Stats().MaxOpenConnections)
}

// A statement issued through a DB built by New produces a slog record.
func TestNew_InstallsLogger(t *testing.T) {
	ctx := context.Background()
	buf, logger := captureLogs(t, slog.LevelDebug)

	db, err := New(ctx, sqlite.Open(testDBPath(t, "logger")), WithDebug(), WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	require.NoError(t, db.Execute(ctx, func(tx *gorm.DB) error { return tx.Exec("SELECT 1").Error }))

	found := false
	for _, r := range decodeRecords(t, buf) {
		if r.Msg == LogMsgQuery || r.Msg == LogMsgSlowQuery || r.Msg == LogMsgQueryError {
			found = true
		}
	}
	require.True(t, found, "no statement record emitted:\n%s", buf.String())
}

type openTarget struct {
	name    string
	dialect Dialect
	dsn     func(t *testing.T) string
}

func openTargets() []openTarget {
	return []openTarget{
		{"SQLite", DialectSQLite, func(t *testing.T) string { return testDBPath(t, "open") }},
		{"PostgreSQL", DialectPostgres, func(t *testing.T) string {
			if !postgresEnabled() {
				t.Skipf("%s is not 1: skipping PostgreSQL integration test", envPostgres)
			}
			return postgresDSN()
		}},
	}
}

func TestOpen_Success(t *testing.T) {
	for _, tc := range openTargets() {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Open(context.Background(), tc.dialect, tc.dsn(t))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })

			require.Equal(t, tc.dialect, db.Dialect())
			require.NoError(t, db.Ping(context.Background()))
		})
	}
}

func TestOpen_InvalidDSN_Fails(t *testing.T) {
	tests := []struct {
		name    string
		dialect Dialect
		dsn     string
	}{
		{"SQLite", DialectSQLite, t.TempDir()}, // a directory: neither openable nor creatable
		{"PostgreSQL", DialectPostgres,
			"host=127.0.0.1 port=1 user=nobody password=nobody dbname=nothing sslmode=disable connect_timeout=2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Open(context.Background(), tc.dialect, tc.dsn)
			require.Error(t, err)
			require.Nil(t, db)
		})
	}
}

func TestOpen_UnknownDBName_InvalidArgument(t *testing.T) {
	db, err := Open(context.Background(), DialectUnknown, "whatever")
	require.Error(t, err)
	require.Nil(t, db)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

func TestDB_Close_Idempotent(t *testing.T) {
	db, _ := setupDB(t)
	require.NoError(t, db.Close())
	require.NoError(t, db.Close())
}

// A statement after Close is CodeUnavailable, not CodeInternal.
func TestDB_OperationAfterClose_Unavailable(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, db.Close())

	_, err := lookupUser(ctx, db, users[0].PublicId)
	require.Error(t, err)
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
}

// ---------------------------------------------------------------------------
// Execute
// ---------------------------------------------------------------------------

func TestExecute_RunsFnOnLiveHandle(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	calls := 0
	var found User
	require.NoError(t, db.Execute(ctx, func(tx *gorm.DB) error {
		calls++
		return tx.Take(&found, "public_id = ?", users[0].PublicId).Error
	}))
	require.Equal(t, 1, calls)
	require.Equal(t, users[0].Email, found.Email)
}

func TestExecute_NilFn_InvalidArgument(t *testing.T) {
	db, _ := setupDB(t)
	err := db.Execute(context.Background(), nil)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

// GORM errors returned by fn are translated; the original stays reachable.
func TestExecute_TranslatesErrors(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	_, err := lookupUser(ctx, db, "usr_missing")
	require.True(t, errors.IsNotFound(err), "got %v", err)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)

	dup := newUser("Dup", "admin")
	dup.PublicId = users[0].PublicId
	err = create(ctx, db, dup)
	require.True(t, errors.IsAlreadyExists(err), "got %v", err)
}

// An error fn returns that already carries a code keeps it.
func TestExecute_PreservesDomainCode(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	err := db.Execute(ctx, func(*gorm.DB) error {
		return errors.New(ctx, "db.test", errors.CodePolicyViolation, "denied")
	})
	require.True(t, errors.IsPolicyViolation(err), "got %v", err)
}

// An open breaker rejects without calling fn, as CodeUnavailable.
func TestExecute_CircuitBreakerOpen(t *testing.T) {
	ctx := context.Background()
	cb := &stubBreaker{}
	db, _ := setupDB(t, WithCircuitBreaker(cb))
	cb.Open = true // after New, whose Ping goes through the breaker too

	ran := false
	err := db.Execute(ctx, func(*gorm.DB) error { ran = true; return nil })
	require.False(t, ran)
	require.True(t, errors.IsUnavailable(err), "got %v", err)

	// A failure of fn itself is not reported as an open circuit.
	cb.Open = false
	sentinel := stderrors.New("boom")
	err = db.Execute(ctx, func(*gorm.DB) error { return sentinel })
	require.ErrorIs(t, err, sentinel)
	require.False(t, errors.IsUnavailable(err), "got %v", err)
}

func TestExecute_QueryTimeout(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	err := db.Execute(ctx, func(tx *gorm.DB) error {
		<-tx.Statement.Context.Done()
		return tx.Statement.Context.Err()
	}, WithQueryTimeout(10*time.Millisecond))
	require.True(t, errors.IsUnavailable(err), "got %v", err)
}

// ---------------------------------------------------------------------------
// Now
// ---------------------------------------------------------------------------

func TestDB_Now_OutsideTransaction(t *testing.T) {
	db, _ := setupDB(t)

	before := time.Now().UTC()
	now, err := db.Now(context.Background())
	require.NoError(t, err)
	require.Equal(t, time.UTC, now.Location())
	require.False(t, now.Before(before))
}

// Inside a transaction Now is stable and equal to the start time; two
// transactions get two times.
func TestDoTx_Now_StableWithinTransaction(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	var first, second, other time.Time
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		var err error
		first, err = tx.Now(ctx)
		require.NoError(t, err)
		time.Sleep(2 * time.Millisecond)
		second, err = tx.Now(ctx)
		return err
	}))
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		var err error
		other, err = tx.Now(ctx)
		return err
	}))

	require.False(t, first.IsZero())
	require.Equal(t, first, second, "one transaction, one time")
	require.True(t, other.After(first), "a later transaction gets a later time")
}

// A joined DoTx shares the outer transaction's time.
func TestDoTx_Now_SharedWithJoinedTransaction(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, outer Handle) error {
		want, _ := outer.Now(ctx)
		return outer.DoTx(ctx, func(ctx context.Context, inner Handle) error {
			got, _ := inner.Now(ctx)
			require.Equal(t, want, got)
			return nil
		})
	}))
}

// ---------------------------------------------------------------------------
// DoTx — commit, rollback, retry
// ---------------------------------------------------------------------------

func TestDoTx_Commit(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		require.True(t, tx.IsTx())
		return create(ctx, tx, u)
	}))
	require.True(t, userExists(t, g, u.PublicId))
}

func TestDoTx_RollbackOnHandlerError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	sentinel := stderrors.New("handler failed")
	u := newUser("Alice", "admin")
	err := db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		return sentinel
	})

	require.ErrorIs(t, err, sentinel)
	requireUserRowGone(t, g, u.PublicId)
}

func TestDoTx_MultipleWritesRollbackTogether(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)

	role := newRole("auditor")
	u := newUser("Alice", "admin", role)
	err := db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if err := create(ctx, tx, role); err != nil {
			return err
		}
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		return stderrors.New("abort")
	})
	require.Error(t, err)

	requireUserRowGone(t, g, u.PublicId)
	var roles int64
	require.NoError(t, g.Model(&Role{}).Where("public_id = ?", role.PublicId).Count(&roles).Error)
	require.Zero(t, roles, "neither write may survive")
}

func TestDoTx_HandlerSeesOwnWrites(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		found, err := lookupUser(ctx, tx, u.PublicId)
		require.NoError(t, err)
		require.Equal(t, u.Email, found.Email)
		return nil
	}))
}

// A panic rolls back, propagates, and does not leak an open transaction.
func TestDoTx_HandlerPanics_RollsBack(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.Panics(t, func() {
		_ = db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
			require.NoError(t, create(ctx, tx, u))
			panic("handler exploded")
		})
	})

	requireUserRowGone(t, g, u.PublicId)
	require.NoError(t, create(ctx, db, newUser("Bob", "admin")))
}

func TestDoTx_NilHandler_InvalidArgument(t *testing.T) {
	db, _ := setupDB(t)
	err := db.DoTx(context.Background(), nil)
	require.True(t, errors.IsInvalidArgument(err), "got %v", err)
}

func TestDoTx_RetriesRetryableError(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	require.NoError(t, db.DoTx(ctx, func(context.Context, Handle) error {
		calls++
		if calls == 1 {
			return retryableErr()
		}
		return nil
	}, WithBackoff(ConstBackoff{})))
	require.Equal(t, 2, calls)
}

// CheckRows' stale-version result is retried by the default classifier.
func TestDoTx_RetriesStaleVersion(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, _ Handle) error {
		calls++
		if calls == 1 {
			return errors.New(ctx, "db.test", errors.CodeStaleVersion, "lost race")
		}
		return nil
	}, WithBackoff(ConstBackoff{})))
	require.Equal(t, 2, calls)
}

func TestDoTx_DoesNotRetryTerminalError(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(ctx context.Context, _ Handle) error {
		calls++
		return errors.New(ctx, "db.test", errors.CodeNotFound, "gone")
	}, WithBackoff(ConstBackoff{}))
	require.True(t, errors.IsNotFound(err))
	require.Equal(t, 1, calls)
}

// Exhaustion is CodeUnavailable wrapping the last cause.
func TestDoTx_ExhaustsRetryLimit(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Handle) error {
		calls++
		return retryableErr()
	}, WithRetryLimit(2), WithBackoff(ConstBackoff{}))

	require.Equal(t, 3, calls, "one attempt plus two retries")
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.True(t, errors.IsSerializationFailure(err), "the cause stays reachable")
}

func TestDoTx_RetryLimitZero(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Handle) error {
		calls++
		return retryableErr()
	}, WithRetryLimit(0))
	require.Error(t, err)
	require.Equal(t, 1, calls)
}

func TestDoTx_UsesBackoffBetweenAttempts(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	b := &stubBackoff{}
	_ = db.DoTx(ctx, func(context.Context, Handle) error { return retryableErr() },
		WithRetryLimit(3), WithBackoff(b))
	require.Equal(t, []int{0, 1, 2}, b.Attempts)
}

func TestDoTx_ContextCancelledDuringRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Handle) error {
		calls++
		cancel()
		return retryableErr()
	}, WithRetryLimit(5), WithBackoff(ConstBackoff{Wait: time.Second}))

	require.Equal(t, 1, calls)
	require.True(t, errors.IsUnavailable(err), "got %v", err)
	require.ErrorIs(t, err, context.Canceled)
}

func TestDoTx_WithRetryable_CustomClassifier(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	domainErr := stderrors.New("domain conflict")
	calls := 0
	require.NoError(t, db.DoTx(ctx, func(context.Context, Handle) error {
		calls++
		if calls < 3 {
			return domainErr
		}
		return nil
	}, WithRetryable(func(err error) bool { return stderrors.Is(err, domainErr) }),
		WithBackoff(ConstBackoff{})))
	require.Equal(t, 3, calls)
}

// Each attempt starts from a clean state: the failed attempt's write is gone.
func TestDoTx_RollsBackBetweenRetries(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	calls := 0
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		calls++
		u := newUser(fmt.Sprintf("attempt%d", calls), "admin")
		if err := create(ctx, tx, u); err != nil {
			return err
		}
		if calls == 1 {
			return retryableErr()
		}
		return nil
	}, WithBackoff(ConstBackoff{})))

	require.Equal(t, int64(1), countUserRows(t, g), "only the successful attempt's row survives")
}

// An open breaker rejects the whole unit of work without running the handler.
func TestDoTx_CircuitBreakerOpen(t *testing.T) {
	ctx := context.Background()
	cb := &stubBreaker{}
	db, _ := setupDB(t, WithCircuitBreaker(cb))
	cb.Open = true

	ran := false
	err := db.DoTx(ctx, func(context.Context, Handle) error { ran = true; return nil })
	require.False(t, ran)
	require.True(t, errors.IsUnavailable(err), "got %v", err)
}

// ---------------------------------------------------------------------------
// DoTx — joining and savepoints
// ---------------------------------------------------------------------------

// The handler's handle is transaction-scoped: what it writes is not visible
// outside until commit.
func TestDoTx_HandleIsTransactionScoped(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		require.NoError(t, create(ctx, tx, u))
		require.True(t, tx.IsTx())
		require.Equal(t, DialectSQLite, tx.Dialect())
		return nil
	}))
	require.True(t, userExists(t, g, u.PublicId))
}

// By default an inner DoTx joins: its failure fails the whole unit of work.
func TestDoTx_Nested_JoinsOuterByDefault(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	outerUser, innerUser := newUser("Outer", "admin"), newUser("Inner", "admin")
	err := db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if err := create(ctx, tx, outerUser); err != nil {
			return err
		}
		return tx.DoTx(ctx, func(ctx context.Context, inner Handle) error {
			require.NoError(t, create(ctx, inner, innerUser))
			return stderrors.New("inner failed")
		})
	}, WithRetryLimit(0))

	require.Error(t, err)
	requireUserRowGone(t, g, outerUser.PublicId)
	requireUserRowGone(t, g, innerUser.PublicId)
}

// A joined DoTx runs no retry loop of its own.
func TestDoTx_Nested_JoinDoesNotRetry(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	innerCalls := 0
	_ = db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		return tx.DoTx(ctx, func(context.Context, Handle) error {
			innerCalls++
			return retryableErr()
		}, WithRetryLimit(5), WithBackoff(ConstBackoff{}))
	}, WithRetryLimit(0))
	require.Equal(t, 1, innerCalls)
}

// With WithNestedTransaction, an inner failure rolls back to the savepoint and
// the outer transaction carries on.
func TestDoTx_Nested_SavepointInnerFailureIsRecoverable(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	outerUser, innerUser := newUser("Outer", "admin"), newUser("Inner", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if err := create(ctx, tx, outerUser); err != nil {
			return err
		}
		err := tx.DoTx(ctx, func(ctx context.Context, inner Handle) error {
			require.NoError(t, create(ctx, inner, innerUser))
			return stderrors.New("inner failed")
		}, WithNestedTransaction(), WithRetryLimit(0))
		require.Error(t, err)
		return nil // absorb the inner failure
	}))

	require.True(t, userExists(t, g, outerUser.PublicId))
	requireUserRowGone(t, g, innerUser.PublicId)
}

func TestDoTx_Nested_SavepointSuccessCommitsWithOuter(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	innerUser := newUser("Inner", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		return tx.DoTx(ctx, func(ctx context.Context, inner Handle) error {
			return create(ctx, inner, innerUser)
		}, WithNestedTransaction())
	}))
	require.True(t, userExists(t, g, innerUser.PublicId))
}

func TestDoTx_WithNestedTransaction_OutsideTransaction_NoEffect(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		return create(ctx, tx, u)
	}, WithNestedTransaction()))
	require.True(t, userExists(t, g, u.PublicId))
}

// ---------------------------------------------------------------------------
// DoTx — read-only and isolation
// ---------------------------------------------------------------------------

// A write in a read-only transaction fails as CodeInvalidArgument on both
// dialects, and the connection is not left read-only for its next user.
func TestDoTx_WithReadOnly_RejectsWrites(t *testing.T) {
	ctx := context.Background()
	for _, setup := range []struct {
		name string
		fn   func(t *testing.T, opt ...Option) (*DB, *gorm.DB)
	}{{"SQLite", setupDB}, {"PostgreSQL", setupPostgresDB}} {
		t.Run(setup.name, func(t *testing.T) {
			db, g := setup.fn(t, WithMaxOpenConns(1)) // one connection: the next user reuses it
			users, _ := mustCreateSampleUsersWithRoles(t, g)
			before := countUserRows(t, g)

			err := db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
				if _, err := lookupUser(ctx, tx, users[0].PublicId); err != nil {
					return err // reads still work
				}
				return create(ctx, tx, newUser("Eve", "admin"))
			}, WithReadOnly(), WithRetryLimit(0))

			require.Error(t, err)
			require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
			require.Equal(t, before, countUserRows(t, g), "no write may reach the database")

			// The same pooled connection accepts writes again.
			require.NoError(t, create(ctx, db, newUser("Frank", "admin")))
			require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
				return create(ctx, tx, newUser("Grace", "admin"))
			}))
		})
	}
}

// SQLite refuses isolation levels it does not provide, before opening anything.
func TestDoTx_UnsupportedIsolation_NotImplemented(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		level     IsolationLevel
		supported bool
	}{
		{IsolationDefault, true},
		{IsolationSerializable, true},
		{IsolationReadCommitted, false},
		{IsolationRepeatableRead, false},
		{IsolationReadOnlyDeferrable, false},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.level), func(t *testing.T) {
			db, _ := setupDB(t)

			ran := false
			err := db.DoTx(ctx, func(context.Context, Handle) error { ran = true; return nil },
				WithTxIsolation(tc.level), WithRetryLimit(0))
			if tc.supported {
				require.NoError(t, err)
				require.True(t, ran)
				return
			}
			require.True(t, errors.IsNotImplemented(err), "want not implemented, got %v", err)
			require.False(t, ran)
		})
	}
}

// [PG] The requested isolation level is in effect from the first statement.
func TestDoTx_WithTxIsolation_Applied(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		level IsolationLevel
		want  string
	}{
		{IsolationDefault, "read committed"},
		{IsolationReadCommitted, "read committed"},
		{IsolationRepeatableRead, "repeatable read"},
		{IsolationSerializable, "serializable"},
	}
	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			db, _ := setupPostgresDB(t)
			require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
				require.Equal(t, tc.want, showSetting(t, ctx, tx, "transaction_isolation"))
				return nil
			}, WithTxIsolation(tc.level)))
		})
	}
}

// [PG] READ ONLY DEFERRABLE implies read-only.
func TestDoTx_ReadOnlyDeferrable_SetsDeferrable(t *testing.T) {
	ctx := context.Background()
	db, _ := setupPostgresDB(t)

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		require.Equal(t, "serializable", showSetting(t, ctx, tx, "transaction_isolation"))
		require.Equal(t, "on", showSetting(t, ctx, tx, "transaction_read_only"))
		require.Equal(t, "on", showSetting(t, ctx, tx, "transaction_deferrable"))
		return nil
	}, WithTxIsolation(IsolationReadOnlyDeferrable)))
}

// [PG] Two serializable transactions with a write skew: one is aborted with
// 40001 and retried, and both writes land.
func TestDoTx_Serializable_RetriesOn40001(t *testing.T) {
	ctx := context.Background()
	db, g := setupPostgresDB(t)
	mustCreateDefaultRoles(t, g)

	rows := []*User{
		mustCreateUser(t, g, newUser("Alice", "admin")),
		mustCreateUser(t, g, newUser("Bob", "admin")),
	}
	read := [2]chan struct{}{make(chan struct{}), make(chan struct{})}

	var (
		wg       sync.WaitGroup
		errs     [2]error
		attempts [2]int
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mine, theirs := rows[i], rows[1-i]
			errs[i] = db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
				attempts[i]++
				if _, err := lookupUser(ctx, tx, theirs.PublicId); err != nil {
					return err
				}
				if attempts[i] == 1 {
					close(read[i])
					<-read[1-i]
				}
				return tx.Execute(ctx, func(g *gorm.DB) error {
					return g.Model(&User{}).Where("public_id = ?", mine.PublicId).
						Update("email", fmt.Sprintf("skew-%d@example.com", i)).Error
				})
			}, WithTxIsolation(IsolationSerializable), WithRetryLimit(5),
				WithBackoff(ConstBackoff{Wait: 5 * time.Millisecond}))
		}(i)
	}
	wg.Wait()

	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Greater(t, attempts[0]+attempts[1], 2, "one transaction must have been retried")
	for i, u := range rows {
		require.Equal(t, fmt.Sprintf("skew-%d@example.com", i), requireUserRow(t, g, u.PublicId).Email)
	}
}

// ---------------------------------------------------------------------------
// DoTx — failed rollback
// ---------------------------------------------------------------------------

func TestDoTx_RollbackFailure_IsLogged(t *testing.T) {
	ctx := context.Background()
	buf, logger := captureLogs(t, slog.LevelDebug)

	fail, dialector := failRollbackDialector(t)
	db, err := New(ctx, dialector, WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	g := db.underlying
	require.NoError(t, g.AutoMigrate(testModels...))
	mustCreateDefaultRoles(t, g)

	refused := &vetError{msg: "handler fails"}
	u := newUser("Alice", "admin")

	fail.Store(true)
	err = db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
		if cerr := create(ctx, tx, u); cerr != nil {
			return cerr
		}
		return errors.Wrap(ctx, "db.test", refused, errors.WithCode(errors.CodeInvalidArgument))
	}, WithRetryLimit(0))
	fail.Store(false)

	require.ErrorIs(t, err, refused, "the caller still receives the handler's own error")
	require.ErrorIs(t, err, errRollbackRefused, "and the rollback's own error")
	require.True(t, errors.IsFailedRollback(err), "got %v", err)
	require.True(t, errors.IsInvalidArgument(err), "the handler's code survives, got %v", err)

	n := 0
	for _, r := range decodeRecords(t, buf) {
		if r.Msg == LogMsgRollbackFailed {
			n++
			require.Equal(t, "ERROR", r.Level)
			require.Contains(t, r.Error, errRollbackRefused.Error())
		}
	}
	require.Equal(t, 1, n, "exactly one rollback-failure record:\n%s", buf.String())
	requireUserRowGone(t, g, u.PublicId)
}

func TestDoTx_RollbackFailure_StillRetriesRetryableCause(t *testing.T) {
	ctx := context.Background()

	arrange := func(t *testing.T) (*DB, *gorm.DB, *atomic.Bool) {
		fail, dialector := failRollbackDialector(t)
		db, err := New(ctx, dialector)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		g := db.underlying
		require.NoError(t, g.AutoMigrate(testModels...))
		mustCreateDefaultRoles(t, g)
		return db, g, fail
	}

	t.Run("the cause decides: retried", func(t *testing.T) {
		db, g, fail := arrange(t)
		calls := 0
		u := newUser("Alice", "admin")
		require.NoError(t, db.DoTx(ctx, func(ctx context.Context, tx Handle) error {
			calls++
			if calls == 1 {
				fail.Store(true)
				return retryableErr()
			}
			fail.Store(false)
			return create(ctx, tx, u)
		}, WithBackoff(ConstBackoff{})))
		require.Equal(t, 2, calls)
		require.True(t, userExists(t, g, u.PublicId))
	})

	t.Run("a caller classifier can refuse it", func(t *testing.T) {
		db, g, fail := arrange(t)
		calls := 0
		fail.Store(true)
		err := db.DoTx(ctx, func(context.Context, Handle) error {
			calls++
			return retryableErr()
		}, WithRetryable(func(err error) bool {
			return errors.IsConcurrencyConflict(err) && !errors.IsFailedRollback(err)
		}), WithRetryLimit(5), WithBackoff(ConstBackoff{}))
		fail.Store(false)

		require.Equal(t, 1, calls)
		require.True(t, errors.IsFailedRollback(err), "got %v", err)
		require.Zero(t, countUserRows(t, g))
	})
}

// ---------------------------------------------------------------------------
// CheckRows
// ---------------------------------------------------------------------------

// A guarded update that matches no row is CodeStaleVersion; an unguarded one is
// CodeNotFound; a matching one is nil. The two zero-row meanings never collapse.
func TestCheckRows(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)
	u := users[0]

	update := func(where string, args ...any) *gorm.DB {
		var res *gorm.DB
		_ = db.Execute(ctx, func(tx *gorm.DB) error {
			res = tx.Model(&User{}).Where(where, args...).Update("email", "x@example.com")
			return nil
		})
		return res
	}

	require.NoError(t, CheckRows(ctx, update("public_id = ? AND version = ?", u.PublicId, u.Version), true))

	err := CheckRows(ctx, update("public_id = ? AND version = ?", u.PublicId, u.Version+10), true)
	require.True(t, errors.IsStaleVersion(err), "got %v", err)
	require.False(t, errors.IsNotFound(err))

	err = CheckRows(ctx, update("public_id = ?", "usr_missing"), false)
	require.True(t, errors.IsNotFound(err), "got %v", err)
	require.False(t, errors.IsStaleVersion(err))
}

func TestCheckRows_TranslatesStatementError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	var res *gorm.DB
	_ = db.Execute(ctx, func(tx *gorm.DB) error {
		dup := newUser("Dup", "admin")
		dup.PublicId = users[0].PublicId
		res = tx.Create(dup)
		return nil
	})
	err := CheckRows(ctx, res, false)
	require.True(t, errors.IsAlreadyExists(err), "got %v", err)
}
