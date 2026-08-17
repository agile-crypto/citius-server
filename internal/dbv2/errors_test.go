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

// 5.1 — wrapErrorIfNotNil(nil) is nil. Every method funnels through it, so a
// non-nil return here would turn every success into a failure.
func TestWrapError_Nil(t *testing.T) {
	require.NoError(t, wrapErrorIfNotNil(context.Background(), "dbv2.test", nil))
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
			got := wrapErrorIfNotNil(context.Background(), "dbv2.test", tc.err)
			require.Equal(t, tc.want, codeOf(t, got))
		})
	}
}

// 5.3
func TestWrapError_UnknownError_CodeInternal(t *testing.T) {
	got := wrapErrorIfNotNil(context.Background(), "dbv2.test", stderrors.New("boom"))
	require.Equal(t, errors.CodeInternal, codeOf(t, got))
}

// 5.4 — a meaning assigned deeper in the layer is never overwritten by a
// shallower wrap.
func TestWrapError_PreservesExistingCode(t *testing.T) {
	inner := errors.New(context.Background(), "dbv2.inner", errors.CodeUnauthenticated, "nope")

	got := wrapErrorIfNotNil(context.Background(), "dbv2.outer", inner)
	require.Equal(t, errors.CodeUnauthenticated, codeOf(t, got))
}

// 5.5 — the returned error's Op is the passed op and the original is reachable
// via Unwrap, so the chain reads like a call stack.
func TestWrapError_ExtendsOpChain(t *testing.T) {
	cause := stderrors.New("cause")

	got := wrapErrorIfNotNil(context.Background(), "dbv2.(DB).Create", cause)

	var e *errors.Error
	require.True(t, errors.As(got, &e))
	require.Equal(t, errors.Op("dbv2.(DB).Create"), e.Op)
	require.Equal(t, cause, stderrors.Unwrap(got))
	require.True(t, stderrors.Is(got, cause))
}

// 5.6 — translation adds meaning, it does not sever the cause.
func TestWrapError_PreservesWrappedSentinel(t *testing.T) {
	got := wrapErrorIfNotNil(context.Background(), "dbv2.test",
		fmt.Errorf("query failed: %w", gorm.ErrRecordNotFound))

	require.True(t, stderrors.Is(got, gorm.ErrRecordNotFound))
	require.Equal(t, errors.CodeNotFound, codeOf(t, got))
}

// 5.7 — no driver or GORM input produces CodeStaleVersion: it is not recognizable
// from a driver error, and only the write path may assign it.
func TestWrapError_NeverProducesStaleVersion(t *testing.T) {
	inputs := []error{
		gorm.ErrRecordNotFound, gorm.ErrDuplicatedKey, gorm.ErrForeignKeyViolated,
		gorm.ErrInvalidData, gorm.ErrPrimaryKeyRequired, gorm.ErrModelValueRequired,
		gorm.ErrInvalidField, gorm.ErrMissingWhereClause, gorm.ErrNotImplemented,
		sql.ErrConnDone, sql.ErrNoRows, context.Canceled, context.DeadlineExceeded,
		stderrors.New("boom"),
		stderrors.New("database is locked"),
		stderrors.New("connection refused"),
		&pgconn.PgError{Code: "40001"},
		&pgconn.PgError{Code: "40P01"},
		&pgconn.PgError{Code: "23505"},
	}
	for _, in := range inputs {
		got := wrapErrorIfNotNil(context.Background(), "dbv2.test", in)
		require.NotEqual(t, errors.CodeStaleVersion, codeOf(t, got),
			"input %v must not translate to CodeStaleVersion", in)
	}
}

// 5.8 — SQLite BUSY surfaces as a serialization failure. This equivalence is what
// lets the retry loop be tested without PostgreSQL.
func TestClassifyDriverError_SQLiteBusy(t *testing.T) {
	// gorm.io/driver/sqlite avoids the CGO error type, so BUSY reaches the layer
	// as the driver's message rather than as extended code 5.
	require.Equal(t, errors.CodeSerializationFailure,
		classifyDriverError(stderrors.New("database is locked")))
}

// 5.9 — SQLite LOCKED likewise.
func TestClassifyDriverError_SQLiteLocked(t *testing.T) {
	require.Equal(t, errors.CodeSerializationFailure,
		classifyDriverError(stderrors.New("database table is locked")))
}

// 5.10 — a non-driver error yields CodeUnknown, so wrapError falls back to
// CodeInternal.
func TestClassifyDriverError_Unrecognized(t *testing.T) {
	require.Equal(t, errors.CodeUnknown, classifyDriverError(stderrors.New("something else entirely")))
	require.Equal(t, errors.CodeUnknown, classifyDriverError(nil))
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
			require.Equal(t, tc.want, classifyDriverError(err))
			require.Equal(t, tc.want, codeOf(t, wrapErrorIfNotNil(context.Background(), "dbv2.test", err)))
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

	got := wrapErrorIfNotNil(context.Background(), "dbv2.test", dialErr)
	require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
}

// 5.13 — a cancelled context is surfaced as cancellation, not swallowed into
// CodeInternal.
func TestWrapError_ContextCanceled(t *testing.T) {
	got := wrapErrorIfNotNil(context.Background(), "dbv2.test", context.Canceled)

	require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
	require.True(t, stderrors.Is(got, context.Canceled),
		"the caller's cancellation must remain visible")
}

// 5.14 — deadline exceeded is CodeUnavailable with the cause reachable.
func TestWrapError_ContextDeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()

	got := wrapErrorIfNotNil(ctx, "dbv2.test", ctx.Err())

	require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
	require.True(t, stderrors.Is(got, context.DeadlineExceeded))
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
