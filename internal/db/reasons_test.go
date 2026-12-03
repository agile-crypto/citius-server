package db

// Storage reasons: each sentinel rides on its core code, both readable at once,
// and the gRPC status is derived from the code alone.

import (
	"context"
	"database/sql"
	stderrors "errors"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
)

// errWith builds an *errors.Error carrying code, the shape every predicate reads.
func errWith(code errors.Code) error {
	return errors.New(context.TODO(), "db.test", code, "test error")
}

// The reasons are distinct, and none is an *errors.Error: a reason is detail on
// a core-coded error, never a code of its own.
func TestReasons_DistinctAndUncoded(t *testing.T) {
	reasons := []error{
		ErrStaleVersion, ErrSerializationFailure, ErrDeadlock,
		ErrForeignKeyViolated, ErrMultipleRecords, ErrRollbackFailed,
	}
	for i, a := range reasons {
		var e *errors.Error
		require.False(t, errors.As(a, &e), "%v must not carry a code", a)
		for j, b := range reasons {
			if i != j {
				require.NotErrorIs(t, a, b)
			}
		}
	}
}

// Each reason wrapError attaches rides on the documented core code, keeps the
// cause reachable, and maps to the gRPC status of its code.
func TestWrapError_ReasonAndCode(t *testing.T) {
	tests := []struct {
		name   string
		driver Driver
		err    error
		code   errors.Code
		reason error
		grpc   codes.Code
	}{
		{"foreign key (GORM)", nil, gorm.ErrForeignKeyViolated,
			errors.CodeFailedPrecondition, ErrForeignKeyViolated, codes.FailedPrecondition},
		{"serialization failure (driver)", classDriver{Class{errors.CodeConflict, ErrSerializationFailure}},
			stderrors.New("40001"), errors.CodeConflict, ErrSerializationFailure, codes.Aborted},
		{"deadlock (driver)", classDriver{Class{errors.CodeConflict, ErrDeadlock}},
			stderrors.New("40P01"), errors.CodeConflict, ErrDeadlock, codes.Aborted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := wrapError(context.Background(), "db.test", tc.driver, tc.err)

			require.Equal(t, tc.code, codeOf(t, got))
			require.ErrorIs(t, got, tc.reason, "the reason is reachable")
			require.ErrorIs(t, got, tc.err, "the driver cause is still reachable")
			require.Equal(t, tc.grpc, errors.GRPCCode(got))
		})
	}
}

// A generic meaning carries no reason.
func TestWrapError_GenericMeaningHasNoReason(t *testing.T) {
	got := wrapError(context.Background(), "db.test", nil, gorm.ErrRecordNotFound)
	require.True(t, errors.IsNotFound(got))
	for _, r := range []error{ErrStaleVersion, ErrSerializationFailure, ErrDeadlock, ErrForeignKeyViolated} {
		require.NotErrorIs(t, got, r)
	}
}

// The message reads "op: db: deadlock: <driver text>", the format logs rely on.
func TestWrapError_MessageFormat(t *testing.T) {
	driver := classDriver{Class{errors.CodeConflict, ErrDeadlock}}
	got := wrapError(context.Background(), "db.(DB).Execute", driver,
		stderrors.New("ERROR: deadlock detected (SQLSTATE 40P01)"))
	require.Equal(t, "db.(DB).Execute: db: deadlock: ERROR: deadlock detected (SQLSTATE 40P01)", got.Error())
}

// A stale version from CheckRows is CodeConflict, distinct from not-found.
func TestCheckRows_StaleVersionIsConflict(t *testing.T) {
	err := CheckRows(context.Background(), &gorm.DB{Statement: &gorm.Statement{}}, true)
	require.True(t, errors.IsConflict(err))
	require.ErrorIs(t, err, ErrStaleVersion)
	require.False(t, errors.IsNotFound(err), "the defect v1 shipped: stale version read as gone")
	require.Equal(t, codes.Aborted, errors.GRPCCode(err))

	err = CheckRows(context.Background(), &gorm.DB{Statement: &gorm.Statement{}}, false)
	require.True(t, errors.IsNotFound(err))
	require.NotErrorIs(t, err, ErrStaleVersion)
}

// A failed rollback carries the cause's code (plan §2.3: inherited), with
// ErrRollbackFailed, the cause and the rollback's own error all reachable.
func TestFailedRollback_InheritsCauseCode(t *testing.T) {
	ctx := context.Background()
	rbErr := stderrors.New("rollback refused")

	t.Run("conflict cause stays retryable", func(t *testing.T) {
		cause := errors.Wrap(ctx, "db.test", ErrDeadlock, errors.WithCode(errors.CodeConflict))
		err := newRollbackFailure(ctx, "db.test", cause, rbErr)

		require.True(t, errors.IsConflict(err), "the cause's code")
		require.Equal(t, codes.Aborted, errors.GRPCCode(err))
		require.True(t, defaultRetryable(err), "the cause decides retryability")
		require.ErrorIs(t, err, ErrRollbackFailed)
		require.ErrorIs(t, err, ErrDeadlock)
		require.ErrorIs(t, err, cause)
		require.ErrorIs(t, err, rbErr)
	})

	t.Run("terminal cause stays terminal", func(t *testing.T) {
		cause := errWith(errors.CodeInvalidArgument)
		err := newRollbackFailure(ctx, "db.test", cause, rbErr)

		require.True(t, errors.IsInvalidArgument(err))
		require.False(t, defaultRetryable(err))
		require.ErrorIs(t, err, ErrRollbackFailed)
	})
}

// classDriver classifies every error as the given class.
type classDriver struct{ class Class }

func (classDriver) Dialect() Dialect                                      { return DialectPostgres }
func (classDriver) Dialector() gorm.Dialector                             { return nil }
func (d classDriver) ClassifyError(error) (Class, bool)                   { return d.class, true }
func (classDriver) CheckTxOptions(context.Context, TxOptions) error       { return nil }
func (classDriver) SQLTxOptions(TxOptions) *sql.TxOptions                 { return &sql.TxOptions{} }
func (classDriver) AfterBegin(context.Context, *gorm.DB, TxOptions) error { return nil }
func (classDriver) BeforeEnd(context.Context, *gorm.DB, TxOptions) error  { return nil }
