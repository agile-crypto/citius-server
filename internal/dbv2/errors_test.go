package dbv2

// §5 — Error translation, and §6 — Retry classification.
//
// The point of the whole file: callers branch on meaning, never on driver
// strings. A regression here is invisible at the call site and catastrophic in
// the retry loop, which is why the mapping is pinned input by input.

import (
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// codeOf extracts the Code an *errors.Error carries, failing the test when the
// error is not one.
func codeOf(t *testing.T, err error) errors.Code {
	t.Helper()

	var e *errors.Error
	require.True(t, errors.As(err, &e), "expected an *errors.Error, got %T: %v", err, err)
	return e.Code
}

var dbNames []DBName = func() []DBName {
	res := make([]DBName, 0, len(DBNameStrings)-1) // -1 to skip DBNameUnknown
	for dbName, _ := range DBNameStrings {
		if dbName == DBNameUnknown {
			continue
		}
		res = append(res, dbName)
	}
	return res
}()

// 5.1 — wrapErrorIfNotNil(nil) is nil. Every method funnels through it, so a
// non-nil return here would turn every success into a failure.
func TestWrapErrorIfNotNil_Nil(t *testing.T) {
	for _, dbName := range dbNames {
		require.NoError(t, wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName, nil))
	}

}

// 5.2 — the GORM sentinels map onto their documented codes.
func TestWrapError_GORMSentinels(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want errors.Code
	}{
		{"ErrRecordNotFound", gorm.ErrRecordNotFound, errors.CodeNotFound},
		{"ErrDuplicatedKey", gorm.ErrDuplicatedKey, errors.CodeAlreadyExists},
		{"ErrForeignKeyViolated", gorm.ErrForeignKeyViolated, errors.CodeForeignKeyViolated},
		{"ErrInvalidData", gorm.ErrInvalidData, errors.CodeInvalidArgument},
		{"ErrPrimaryKeyRequired", gorm.ErrPrimaryKeyRequired, errors.CodeInvalidArgument},
		{"ErrModelValueRequired", gorm.ErrModelValueRequired, errors.CodeInvalidArgument},
		{"ErrInvalidField", gorm.ErrInvalidField, errors.CodeInvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, dbName := range dbNames {
				got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName, tc.err)
				require.Equal(t, tc.want, codeOf(t, got))
			}
		})
	}
}

// 5.3
func TestWrapError_UnknownError_CodeInternal(t *testing.T) {
	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName, stderrors.New("boom"))
		require.Equal(t, errors.CodeInternal, codeOf(t, got))
	}
}

// 5.4 — a meaning assigned deeper in the layer is never overwritten by a
// shallower wrap.
func TestWrapError_PreservesExistingCode(t *testing.T) {
	inner := errors.New(context.Background(), "dbv2.inner", errors.CodeUnauthenticated, "nope")
	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.outer", dbName, inner)
		require.Equal(t, errors.CodeUnauthenticated, codeOf(t, got))
	}

}

// 5.5 — the returned error's Op is the passed op and the original is reachable
// via Unwrap, so the chain reads like a call stack.
func TestWrapError_ExtendsOpChain(t *testing.T) {
	cause := stderrors.New("cause")
	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.(DB).Create", dbName, cause)

		var e *errors.Error
		require.True(t, errors.As(got, &e))
		require.Equal(t, errors.Op("dbv2.(DB).Create"), e.Op)
		require.Equal(t, cause, stderrors.Unwrap(got))
		require.True(t, stderrors.Is(got, cause))
	}

}

// 5.6 — translation adds meaning, it does not sever the cause.
func TestWrapError_PreservesWrappedSentinel(t *testing.T) {
	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName,
			fmt.Errorf("query failed: %w", gorm.ErrRecordNotFound))

		require.True(t, stderrors.Is(got, gorm.ErrRecordNotFound))
		require.Equal(t, errors.CodeNotFound, codeOf(t, got))
	}
}

// 5.7 — no driver or GORM input produces CodeStaleVersion: it is not recognizable
// from a driver error, and only the write path may assign it.
//
// The inputs are grouped by the dialect they belong to, because classification is
// dialect-scoped: a fabricated *pgconn.PgError classified under DBNameSQLite would
// not exercise the SQLSTATE path at all, and the case would pass without having
// asked its question.
func TestWrapError_NeverProducesStaleVersion(t *testing.T) {
	dialectFree := []error{
		gorm.ErrRecordNotFound, gorm.ErrDuplicatedKey, gorm.ErrForeignKeyViolated,
		gorm.ErrInvalidData, gorm.ErrPrimaryKeyRequired, gorm.ErrModelValueRequired,
		gorm.ErrInvalidField, gorm.ErrMissingWhereClause, gorm.ErrNotImplemented,
		sql.ErrConnDone, sql.ErrNoRows, context.Canceled, context.DeadlineExceeded,
		stderrors.New("boom"),
		stderrors.New("connection refused"),
	}

	tests := []struct {
		name   string
		dbName DBName
		inputs []error
	}{
		{"dialect-free, on SQLite", DBNameSQLite, dialectFree},
		{"dialect-free, on PostgreSQL", DBNamePostgres, dialectFree},
		{"SQLite result codes", DBNameSQLite, []error{
			sqlite3.Error{Code: sqlite3.ErrBusy},
			sqlite3.Error{Code: sqlite3.ErrLocked},
			sqlite3.Error{Code: sqlite3.ErrCorrupt},
			sqlite3.Error{Code: sqlite3.ErrConstraint},
		}},
		{"PostgreSQL SQLSTATEs", DBNamePostgres, []error{
			&pgconn.PgError{Code: "40001"},
			&pgconn.PgError{Code: "40P01"},
			&pgconn.PgError{Code: "23505"},
			&pgconn.PgError{Code: "53100"},
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, in := range tc.inputs {
				got := wrapErrorIfNotNil(context.Background(), "dbv2.test", tc.dbName, in)
				require.NotEqual(t, errors.CodeStaleVersion, codeOf(t, got),
					"input %v must not translate to CodeStaleVersion", in)
			}
		})
	}
}

// 5.7b — a dialect's vocabulary is never read for another dialect's errors, and
// DBNameUnknown reads neither.
//
// This is the property the dialect-scoped classifier exists for. The alternative,
// trying every dialect's rules against every error, is what lets a PostgreSQL
// error be mistaken for SQLite write contention — and since a serialization
// failure is retryable, that mistake ends in a retry loop rather than an error.
func TestClassifyDriverError_DialectScoped(t *testing.T) {
	busy := sqlite3.Error{Code: sqlite3.ErrBusy}
	serialization := &pgconn.PgError{Code: "40001"}

	t.Run("SQLite codes are not read on PostgreSQL", func(t *testing.T) {
		require.Equal(t, errors.CodeSerializationFailure, classifyDriverError(DBNameSQLite, busy))
		require.Equal(t, errors.CodeUnknown, classifyDriverError(DBNamePostgres, busy))
	})

	t.Run("SQLSTATE is not read on SQLite", func(t *testing.T) {
		require.Equal(t, errors.CodeSerializationFailure,
			classifyDriverError(DBNamePostgres, serialization))
		require.Equal(t, errors.CodeUnknown, classifyDriverError(DBNameSQLite, serialization))
	})

	t.Run("DBNameUnknown reads no dialect", func(t *testing.T) {
		require.Equal(t, errors.CodeUnknown, classifyDriverError(DBNameUnknown, busy))
		require.Equal(t, errors.CodeUnknown, classifyDriverError(DBNameUnknown, serialization))

		// Dialect-free conditions are still classified: an unknown dialect costs
		// the dialect's vocabulary, not the whole classifier.
		require.Equal(t, errors.CodeNotFound,
			classifyDriverError(DBNameUnknown, gorm.ErrRecordNotFound))
		require.Equal(t, errors.CodeUnavailable,
			classifyDriverError(DBNameUnknown, context.Canceled))
	})
}

// 5.8 — SQLite BUSY (result code 5) surfaces as a serialization failure. This
// equivalence with PostgreSQL's 40001 is what lets the retry loop be tested
// without a server.
//
// The case is driven twice. The fabricated error pins the mapping; the real one
// pins the assumption the mapping rests on — that a genuine BUSY reaches the
// layer as a sqlite3.Error with its code intact, rather than as some wrapper the
// classifier never looks inside. Asserting only on a value the test itself built
// would keep passing if the driver stopped handing us that type at all.
func TestClassifyDriverError_SQLiteBusy(t *testing.T) {
	require.Equal(t, errors.CodeSerializationFailure,
		classifyDriverError(DBNameSQLite, sqlite3.Error{Code: sqlite3.ErrBusy}))

	err := provokeSQLiteBusy(t)
	require.Equal(t, errors.CodeSerializationFailure, classifyDriverError(DBNameSQLite, err),
		"a real BUSY must classify as a serialization failure, got %v", err)

	var sqliteErr sqlite3.Error
	require.True(t, stderrors.As(err, &sqliteErr),
		"the driver's own error type must reach the layer, got %T", err)
	require.Equal(t, sqlite3.ErrBusy, sqliteErr.Code)
}

// 5.9 — SQLite LOCKED (result code 6) likewise.
//
// LOCKED is table-level contention and needs shared-cache mode to provoke, which
// the layer never opens; the fabricated error is the honest test here, and 5.8
// already establishes that the type arrives intact.
func TestClassifyDriverError_SQLiteLocked(t *testing.T) {
	require.Equal(t, errors.CodeSerializationFailure,
		classifyDriverError(DBNameSQLite, sqlite3.Error{Code: sqlite3.ErrLocked}))
}

// 5.9b — the message alone no longer classifies. Matching "database is locked"
// in arbitrary text would classify any error carrying that phrase — from any
// dialect, or from an application — as a retryable serialization failure.
func TestClassifyDriverError_LockedMessageWithoutCode(t *testing.T) {
	require.Equal(t, errors.CodeUnknown,
		classifyDriverError(DBNameSQLite, stderrors.New("database is locked")),
		"the phrase alone must not stand in for the driver's result code")
}

// 5.10 — a non-driver error yields CodeUnknown, so wrapError falls back to
// CodeInternal.
func TestClassifyDriverError_Unrecognized(t *testing.T) {
	for _, dbName := range dbNames {
		require.Equal(t, errors.CodeUnknown, classifyDriverError(dbName, stderrors.New("something else entirely")))
		require.Equal(t, errors.CodeUnknown, classifyDriverError(dbName, nil))
	}
}

// 5.11 [PG] — SQLSTATE translation, using fabricated *pgconn.PgError values: it
// needs the driver but not a live server.
func TestClassifyDriverError_PostgresSQLSTATE(t *testing.T) {
	tests := []struct {
		state string
		want  errors.Code
	}{
		{"23505", errors.CodeAlreadyExists},
		{"23503", errors.CodeForeignKeyViolated},
		{"40001", errors.CodeSerializationFailure},
		{"40P01", errors.CodeDeadlock},
		{"57P01", errors.CodeUnavailable},
		{"08006", errors.CodeUnavailable},
		{"53100", errors.CodeDataLoss},
	}
	for _, tc := range tests {
		t.Run(tc.state, func(t *testing.T) {
			err := &pgconn.PgError{Code: tc.state, Message: "fabricated"}
			require.Equal(t, tc.want, classifyDriverError(DBNamePostgres, err))
			require.Equal(t, tc.want, codeOf(t, wrapErrorIfNotNil(context.Background(), "dbv2.test", DBNamePostgres, err)))
		})
	}
}

// 5.12 — a dialled-but-refused connection is CodeUnavailable.
func TestWrapError_ConnectionRefused(t *testing.T) {
	// A real dial to a closed port, so the error is the driver-level value the
	// layer actually sees rather than a fabricated string.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	_, dialErr := net.DialTimeout("tcp", addr, 2*time.Second)
	require.Error(t, dialErr)

	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName, dialErr)
		require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
	}
}

// 5.13 — a cancelled context is surfaced as cancellation, not swallowed into
// CodeInternal.
func TestWrapError_ContextCanceled(t *testing.T) {
	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dbName, context.Canceled)

		require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
		require.True(t, stderrors.Is(got, context.Canceled),
			"the caller's cancellation must remain visible")
	}
}

// 5.14 — deadline exceeded is CodeUnavailable with the cause reachable.
func TestWrapError_ContextDeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()

	for _, dbName := range dbNames {
		got := wrapErrorIfNotNil(ctx, "dbv2.test", dbName, ctx.Err())

		require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
		require.True(t, stderrors.Is(got, context.DeadlineExceeded))
	}
}

// ---------------------------------------------------------------------------
// §6 — Retry classification
// ---------------------------------------------------------------------------

// 6.1
func TestDefaultRetryable_RetriesConflicts(t *testing.T) {
	for _, code := range []errors.Code{
		errors.CodeStaleVersion, errors.CodeSerializationFailure,
		errors.CodeDeadlock, errors.CodeTicketAlreadyRedeemed,
	} {
		require.True(t, defaultRetryable(errWith(code)), "code %d must be retryable", code)
	}
}

// 6.2
func TestDefaultRetryable_RejectsTerminal(t *testing.T) {
	for _, code := range []errors.Code{
		errors.CodeNotFound, errors.CodeAlreadyExists, errors.CodeInvalidArgument,
		errors.CodeDataLoss, errors.CodeNotImplemented,
	} {
		require.False(t, defaultRetryable(errWith(code)), "code %d must not be retryable", code)
	}
	require.False(t, defaultRetryable(stderrors.New("plain")))
}

// 6.3 — CodeUnavailable is deliberately not retryable: retrying a connection
// failure inside the same loop is how a local outage becomes a retry storm.
func TestDefaultRetryable_RejectsUnavailable(t *testing.T) {
	require.False(t, defaultRetryable(errWith(errors.CodeUnavailable)))
}

// 6.4
func TestDefaultRetryable_Nil(t *testing.T) {
	require.False(t, defaultRetryable(nil))
}

// 6.5 — with WithRetryable the caller's function decides, including retrying
// something the default rejects.
func TestIsRetryable_UsesCallerClassifier(t *testing.T) {
	opts := getOpts(WithRetryable(func(err error) bool {
		return errors.IsNotFound(err)
	}))

	require.True(t, isRetryable(opts, errWith(errors.CodeNotFound)))
	require.False(t, isRetryable(opts, errWith(errors.CodeDeadlock)))
}

// 6.6 — a caller classifier refusing a default-retryable error is honoured; the
// layer never ORs its default in.
func TestIsRetryable_CallerClassifierCanRefuseDefault(t *testing.T) {
	opts := getOpts(WithRetryable(func(error) bool { return false }))

	require.False(t, isRetryable(opts, errWith(errors.CodeDeadlock)))
	require.False(t, isRetryable(opts, errWith(errors.CodeStaleVersion)))
}

// 6.7
func TestIsRetryable_FallsBackToDefault(t *testing.T) {
	opts := getOpts()

	require.True(t, isRetryable(opts, errWith(errors.CodeSerializationFailure)))
	require.False(t, isRetryable(opts, errWith(errors.CodeNotFound)))
}

// 6.8 — a nil error is not retryable regardless of classifier, and the classifier
// is not invoked.
func TestIsRetryable_NilError(t *testing.T) {
	called := false
	opts := getOpts(WithRetryable(func(error) bool {
		called = true
		return true
	}))

	require.False(t, isRetryable(opts, nil))
	require.False(t, called, "the classifier must not be consulted for a nil error")
	require.False(t, isRetryable(getOpts(), nil))
}
