package dbv2

// §2 — Error codes in internal/errors.
//
// testcases.md places these in internal/errors/codes_test.go; they live here
// because the task requires every test to be implemented in the dbv2 package.
// Nothing is lost by the move: every element under test (the Code constants, the
// predicates, GRPCCode) is exported, and this is the package that depends on the
// meanings being distinct.

import (
	"context"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// allCodes is every Code constant with its name, so a failure names the constant
// rather than an integer.
var allCodes = []struct {
	name string
	code errors.Code
}{
	{"CodeUnknown", errors.CodeUnknown},
	{"CodeInternal", errors.CodeInternal},
	{"CodeInvalidArgument", errors.CodeInvalidArgument},
	{"CodeNotFound", errors.CodeNotFound},
	{"CodeKeyNotFound", errors.CodeKeyNotFound},
	{"CodePolicyNotFound", errors.CodePolicyNotFound},
	{"CodeTemplateNotFound", errors.CodeTemplateNotFound},
	{"CodeProviderNotFound", errors.CodeProviderNotFound},
	{"CodePolicyViolation", errors.CodePolicyViolation},
	{"CodeAlreadyExists", errors.CodeAlreadyExists},
	{"CodeNotImplemented", errors.CodeNotImplemented},
	{"CodeUnauthenticated", errors.CodeUnauthenticated},
	{"CodeUnavailable", errors.CodeUnavailable},
	{"CodeDataLoss", errors.CodeDataLoss},
	{"CodeFailedPrecondition", errors.CodeFailedPrecondition},
	{"CodeWrapping", errors.CodeWrapping},
	{"CodeUnwrapping", errors.CodeUnwrapping},
	{"CodeMultipleRecords", errors.CodeMultipleRecords},
	{"CodeStaleVersion", errors.CodeStaleVersion},
	{"CodeForeignKeyViolated", errors.CodeForeignKeyViolated},
	{"CodeSerializationFailure", errors.CodeSerializationFailure},
	{"CodeDeadlock", errors.CodeDeadlock},
	{"CodeTicketNotFound", errors.CodeTicketNotFound},
	{"CodeTicketAlreadyRedeemed", errors.CodeTicketAlreadyRedeemed},
	{"CodeFailedRollback", errors.CodeFailedRollback},
}

// errWith builds an *errors.Error carrying code, the shape every predicate reads.
func errWith(code errors.Code) error {
	return errors.New(context.TODO(), "dbv2.test", code, "test error")
}

// wrapTwice wraps err twice, mimicking the Op chain a real call stack produces.
func wrapTwice(err error) error {
	return errors.Wrap(context.TODO(), "dbv2.test.outer", errors.Wrap(context.TODO(), "dbv2.test.inner", err))
}

// 2.1 — no two Code constants share a value, and the storage codes occupy 17–24.
func TestStorageCodes_AreDistinct(t *testing.T) {
	seen := map[errors.Code]string{}
	for _, c := range allCodes {
		prev, dup := seen[c.code]
		require.False(t, dup, "%s and %s share the value %d", prev, c.name, c.code)
		seen[c.code] = c.name
	}

	storage := []struct {
		name string
		code errors.Code
		want errors.Code
	}{
		{"CodeMultipleRecords", errors.CodeMultipleRecords, 17},
		{"CodeStaleVersion", errors.CodeStaleVersion, 18},
		{"CodeForeignKeyViolated", errors.CodeForeignKeyViolated, 19},
		{"CodeSerializationFailure", errors.CodeSerializationFailure, 20},
		{"CodeDeadlock", errors.CodeDeadlock, 21},
		{"CodeTicketNotFound", errors.CodeTicketNotFound, 22},
		{"CodeTicketAlreadyRedeemed", errors.CodeTicketAlreadyRedeemed, 23},
		{"CodeFailedRollback", errors.CodeFailedRollback, 24},
	}
	for _, c := range storage {
		require.Equalf(t, c.want, c.code,
			"%s must be %d: a code inserted mid-list silently renumbers the rest", c.name, c.want)
	}
}

// requirePredicateOnlyFor asserts that pred is true for want and false for every
// other code, plus a plain error.
func requirePredicateOnlyFor(t *testing.T, name string, pred func(error) bool, want errors.Code) {
	t.Helper()

	for _, c := range allCodes {
		if c.code == errors.CodeUnknown {
			continue
		}
		got := pred(errWith(c.code))
		require.Equalf(t, c.code == want, got, "%s(%s)", name, c.name)
	}
	require.Falsef(t, pred(fmt.Errorf("plain")), "%s(plain error)", name)
	require.Falsef(t, pred(nil), "%s(nil)", name)
}

// 2.2 — IsStaleVersion is true only for CodeStaleVersion; notably false for
// CodeNotFound, which is the distinction v1 lost.
func TestIsStaleVersion(t *testing.T) {
	requirePredicateOnlyFor(t, "IsStaleVersion", errors.IsStaleVersion, errors.CodeStaleVersion)
	require.False(t, errors.IsStaleVersion(errWith(errors.CodeNotFound)))
	require.False(t, errors.IsStaleVersion(errWith(errors.CodeDeadlock)))
}

// 2.3
func TestIsMultipleRecords(t *testing.T) {
	requirePredicateOnlyFor(t, "IsMultipleRecords", errors.IsMultipleRecords, errors.CodeMultipleRecords)
}

// 2.4
func TestIsForeignKeyViolated(t *testing.T) {
	requirePredicateOnlyFor(t, "IsForeignKeyViolated", errors.IsForeignKeyViolated, errors.CodeForeignKeyViolated)
}

// 2.5
func TestIsSerializationFailure(t *testing.T) {
	requirePredicateOnlyFor(t, "IsSerializationFailure", errors.IsSerializationFailure, errors.CodeSerializationFailure)
}

// 2.6
func TestIsDeadlock(t *testing.T) {
	requirePredicateOnlyFor(t, "IsDeadlock", errors.IsDeadlock, errors.CodeDeadlock)
}

// 2.7
func TestIsTicketNotFound(t *testing.T) {
	requirePredicateOnlyFor(t, "IsTicketNotFound", errors.IsTicketNotFound, errors.CodeTicketNotFound)
}

// 2.8
func TestIsTicketAlreadyRedeemed(t *testing.T) {
	requirePredicateOnlyFor(t, "IsTicketAlreadyRedeemed", errors.IsTicketAlreadyRedeemed, errors.CodeTicketAlreadyRedeemed)
}

// 2.14
func TestIsFailedRollback(t *testing.T) {
	requirePredicateOnlyFor(t, "IsFailedRollback", errors.IsFailedRollback, errors.CodeFailedRollback)
}

// 2.15 — a rollback failure carries two meanings at once: an error shaped the way
// [newRollbackFailure] shapes one answers to CodeFailedRollback and to the code of
// the cause it wraps, and both underlying errors stay reachable with errors.Is.
func TestFailedRollback_CarriesBothCodes(t *testing.T) {
	ctx := context.Background()
	cause := errWith(errors.CodeStaleVersion)
	rbErr := stderrors.New("rollback refused")

	err := newRollbackFailure(ctx, "dbv2.test", cause, rbErr)

	require.True(t, errors.IsFailedRollback(err), "the rollback's own code")
	require.True(t, errors.IsStaleVersion(err), "the cause's code")
	require.False(t, errors.IsNotFound(err), "a code neither of them carries")

	// The cause still decides retryability: the loop is not ended by the rollback
	// failure alone.
	require.True(t, errors.IsConcurrencyConflict(err))
	require.True(t, defaultRetryable(err))

	require.ErrorIs(t, err, cause, "the cause stays reachable")
	require.ErrorIs(t, err, rbErr, "the rollback's error stays reachable")
}

// 2.9 — CodeTicketNotFound satisfies the aggregate IsNotFound.
func TestIsNotFound_IncludesTicketNotFound(t *testing.T) {
	require.True(t, errors.IsNotFound(errWith(errors.CodeTicketNotFound)))
}

// 2.10 — CodeStaleVersion does not satisfy IsNotFound. This is the exact defect
// v1 shipped.
func TestIsNotFound_ExcludesStaleVersion(t *testing.T) {
	require.False(t, errors.IsNotFound(errWith(errors.CodeStaleVersion)))
}

// 2.11
func TestIsConcurrencyConflict(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"stale version", errWith(errors.CodeStaleVersion), true},
		{"serialization failure", errWith(errors.CodeSerializationFailure), true},
		{"deadlock", errWith(errors.CodeDeadlock), true},
		{"ticket already redeemed", errWith(errors.CodeTicketAlreadyRedeemed), true},
		{"not found", errWith(errors.CodeNotFound), false},
		{"already exists", errWith(errors.CodeAlreadyExists), false},
		{"invalid argument", errWith(errors.CodeInvalidArgument), false},
		{"unavailable", errWith(errors.CodeUnavailable), false},
		{"data loss", errWith(errors.CodeDataLoss), false},
		{"plain error", fmt.Errorf("plain"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, errors.IsConcurrencyConflict(tc.err))
		})
	}
}

// 2.12
func TestGRPCCode_StorageCodes(t *testing.T) {
	tests := []struct {
		name string
		code errors.Code
		want codes.Code
	}{
		{"stale version", errors.CodeStaleVersion, codes.Aborted},
		{"serialization failure", errors.CodeSerializationFailure, codes.Aborted},
		{"deadlock", errors.CodeDeadlock, codes.Aborted},
		{"ticket already redeemed", errors.CodeTicketAlreadyRedeemed, codes.Aborted},
		{"foreign key violated", errors.CodeForeignKeyViolated, codes.FailedPrecondition},
		{"ticket not found", errors.CodeTicketNotFound, codes.NotFound},
		{"multiple records", errors.CodeMultipleRecords, codes.Internal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, errors.GRPCCode(errWith(tc.code)))
		})
	}
}

// 2.13 — every predicate still reports true through two levels of wrapping, so an
// Op chain never hides a meaning.
func TestStorageCodePredicates_UnwrapThroughChain(t *testing.T) {
	tests := []struct {
		name string
		code errors.Code
		pred func(error) bool
	}{
		{"IsMultipleRecords", errors.CodeMultipleRecords, errors.IsMultipleRecords},
		{"IsStaleVersion", errors.CodeStaleVersion, errors.IsStaleVersion},
		{"IsForeignKeyViolated", errors.CodeForeignKeyViolated, errors.IsForeignKeyViolated},
		{"IsSerializationFailure", errors.CodeSerializationFailure, errors.IsSerializationFailure},
		{"IsDeadlock", errors.CodeDeadlock, errors.IsDeadlock},
		{"IsTicketNotFound", errors.CodeTicketNotFound, errors.IsTicketNotFound},
		{"IsTicketAlreadyRedeemed", errors.CodeTicketAlreadyRedeemed, errors.IsTicketAlreadyRedeemed},
		{"IsFailedRollback", errors.CodeFailedRollback, errors.IsFailedRollback},
		{"IsNotFound", errors.CodeNotFound, errors.IsNotFound},
		{"IsAlreadyExists", errors.CodeAlreadyExists, errors.IsAlreadyExists},
		{"IsInvalidArgument", errors.CodeInvalidArgument, errors.IsInvalidArgument},
		{"IsUnavailable", errors.CodeUnavailable, errors.IsUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, tc.pred(wrapTwice(errWith(tc.code))))
			require.True(t, errors.IsConcurrencyConflict(wrapTwice(errWith(errors.CodeDeadlock))))
		})
	}
}
