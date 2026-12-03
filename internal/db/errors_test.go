package db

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

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
)

// codeOf extracts the Code an *errors.Error carries, failing the test when the
// error is not one.
func codeOf(t *testing.T, err error) errors.Code {
	t.Helper()

	var e *errors.Error
	require.True(t, errors.As(err, &e), "expected an *errors.Error, got %T: %v", err, err)
	return e.Code
}

// drivers are the classification contexts every generic case must hold under:
// no driver, and a driver that recognizes nothing. Dialect vocabularies are
// tested in their own packages (internal/db/postgres, internal/db/sqlite).
var drivers = []Driver{nil, stubDriver{dialect: DialectPostgres}, stubDriver{dialect: DialectSQLite}}

// codeDriver classifies every error as code (ok false: recognizes nothing), to
// observe where the driver stage sits in the order.
type codeDriver struct {
	stubDriver
	code errors.Code
	ok   bool
}

func (d codeDriver) ClassifyError(error) (Class, bool) { return Class{Code: d.code}, d.ok }

// codeOfClass returns the code classify reports, and whether it classified.
func codeOfClass(driver Driver, err error) errors.Code {
	c, _ := classify(driver, err)
	return c.Code
}

// 5.1 — wrapErrorIfNotNil(nil) is nil. Every method funnels through it, so a
// non-nil return here would turn every success into a failure.
func TestWrapError_Nil(t *testing.T) {
	for _, driver := range drivers {
		require.NoError(t, wrapError(context.Background(), "db.test", driver, nil))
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
		{"ErrForeignKeyViolated", gorm.ErrForeignKeyViolated, errors.CodeFailedPrecondition},
		{"ErrInvalidData", gorm.ErrInvalidData, errors.CodeInvalidArgument},
		{"ErrPrimaryKeyRequired", gorm.ErrPrimaryKeyRequired, errors.CodeInvalidArgument},
		{"ErrModelValueRequired", gorm.ErrModelValueRequired, errors.CodeInvalidArgument},
		{"ErrInvalidField", gorm.ErrInvalidField, errors.CodeInvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, driver := range drivers {
				got := wrapError(context.Background(), "db.test", driver, tc.err)
				require.Equal(t, tc.want, codeOf(t, got))
			}
		})
	}
}

// 5.3
func TestWrapError_UnknownError_CodeInternal(t *testing.T) {
	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.test", driver, stderrors.New("boom"))
		require.Equal(t, errors.CodeInternal, codeOf(t, got))
	}
}

// 5.4 — a meaning assigned deeper in the layer is never overwritten by a
// shallower wrap.
func TestWrapError_PreservesExistingCode(t *testing.T) {
	inner := errors.New(context.Background(), "db.inner", errors.CodeUnauthenticated, "nope")
	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.outer", driver, inner)
		require.Equal(t, errors.CodeUnauthenticated, codeOf(t, got))
	}

}

// 5.5 — the returned error's Op is the passed op and the original is reachable
// via Unwrap, so the chain reads like a call stack.
func TestWrapError_ExtendsOpChain(t *testing.T) {
	cause := stderrors.New("cause")
	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.(DB).Create", driver, cause)

		var e *errors.Error
		require.True(t, errors.As(got, &e))
		require.Equal(t, errors.Op("db.(DB).Create"), e.Op)
		require.Equal(t, cause, stderrors.Unwrap(got))
		require.True(t, stderrors.Is(got, cause))
	}

}

// 5.6 — translation adds meaning, it does not sever the cause.
func TestWrapError_PreservesWrappedSentinel(t *testing.T) {
	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.test", driver,
			fmt.Errorf("query failed: %w", gorm.ErrRecordNotFound))

		require.True(t, stderrors.Is(got, gorm.ErrRecordNotFound))
		require.Equal(t, errors.CodeNotFound, codeOf(t, got))
	}
}

// 5.7 — no GORM or transport input produces ErrStaleVersion: it is not
// recognizable from an error, and only the repository may assign it (CheckRows).
func TestWrapError_NeverProducesStaleVersion(t *testing.T) {
	inputs := []error{
		gorm.ErrRecordNotFound, gorm.ErrDuplicatedKey, gorm.ErrForeignKeyViolated,
		gorm.ErrInvalidData, gorm.ErrPrimaryKeyRequired, gorm.ErrModelValueRequired,
		gorm.ErrInvalidField, gorm.ErrMissingWhereClause, gorm.ErrNotImplemented,
		sql.ErrConnDone, sql.ErrNoRows, context.Canceled, context.DeadlineExceeded,
		stderrors.New("boom"),
		stderrors.New("connection refused"),
	}
	for _, driver := range drivers {
		for _, in := range inputs {
			got := wrapError(context.Background(), "db.test", driver, in)
			require.NotErrorIs(t, got, ErrStaleVersion,
				"input %v must not translate to a stale version", in)
		}
	}
}

// 5.7b — the driver stage runs after the GORM sentinels and before the
// transport stage, and a driver's CodeUnknown falls through.
func TestClassifyError_DriverStageOrder(t *testing.T) {
	dl := codeDriver{code: errors.CodeConflict, ok: true}

	require.Equal(t, errors.CodeNotFound, codeOfClass(dl, gorm.ErrRecordNotFound),
		"GORM sentinels are classified before the driver")
	require.Equal(t, errors.CodeConflict, codeOfClass(dl, context.Canceled),
		"the driver is consulted before transport conditions")
	require.Equal(t, errors.CodeConflict, codeOfClass(dl, stderrors.New("anything")))

	declines := codeDriver{}
	require.Equal(t, errors.CodeUnavailable, codeOfClass(declines, context.Canceled),
		"a driver that does not recognize the error falls through")
	_, ok := classify(declines, stderrors.New("anything"))
	require.False(t, ok, "a declining driver and no other stage: not classified")
	require.Equal(t, errors.CodeUnavailable, codeOfClass(nil, context.Canceled),
		"no driver costs the dialect stage only")
}

// 5.9b — the message alone does not classify write contention. Matching
// "database is locked" in arbitrary text would classify any error carrying that
// phrase as a retryable serialization failure.
func TestClassifyError_LockedMessageWithoutCode(t *testing.T) {
	_, ok := classify(nil, stderrors.New("database is locked"))
	require.False(t, ok, "the phrase alone must not stand in for the driver's result code")
}

// 5.10 — a non-database error is declined, so wrapError falls back to
// CodeInternal.
func TestClassifyError_Unrecognized(t *testing.T) {
	for _, driver := range drivers {
		_, ok := classify(driver, stderrors.New("something else entirely"))
		require.False(t, ok)
		_, ok = classify(driver, nil)
		require.False(t, ok)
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

	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.test", driver, dialErr)
		require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
	}
}

// 5.13 — a cancelled context is surfaced as cancellation, not swallowed into
// CodeInternal.
func TestWrapError_ContextCanceled(t *testing.T) {
	for _, driver := range drivers {
		got := wrapError(context.Background(), "db.test", driver, context.Canceled)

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

	for _, driver := range drivers {
		got := wrapError(ctx, "db.test", driver, ctx.Err())

		require.Equal(t, errors.CodeUnavailable, codeOf(t, got))
		require.True(t, stderrors.Is(got, context.DeadlineExceeded))
	}
}

// ---------------------------------------------------------------------------
// §6 — Retry classification
// ---------------------------------------------------------------------------

// 6.1
func TestDefaultRetryable_RetriesConflicts(t *testing.T) {
	require.True(t, defaultRetryable(errWith(errors.CodeConflict)), "CodeConflict must be retryable")
	for _, reason := range []error{ErrStaleVersion, ErrSerializationFailure, ErrDeadlock} {
		err := errors.Wrap(context.Background(), "db.test", reason, errors.WithCode(errors.CodeConflict))
		require.True(t, defaultRetryable(err), "%v must be retryable", reason)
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
	require.False(t, isRetryable(opts, errWith(errors.CodeConflict)))
}

// 6.6 — a caller classifier refusing a default-retryable error is honoured; the
// layer never ORs its default in.
func TestIsRetryable_CallerClassifierCanRefuseDefault(t *testing.T) {
	opts := getOpts(WithRetryable(func(error) bool { return false }))

	require.False(t, isRetryable(opts, errWith(errors.CodeConflict)))
}

// 6.7
func TestIsRetryable_FallsBackToDefault(t *testing.T) {
	opts := getOpts()

	require.True(t, isRetryable(opts, errWith(errors.CodeConflict)))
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
