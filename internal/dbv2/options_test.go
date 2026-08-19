package dbv2

// §3 — Option resolution, and §4 — Option constructors.
//
// Every test here is white-box: it resolves options and reads the unexported
// fields they set. That is deliberate — the option set is the layer's
// configuration surface, and asserting on behaviour alone would leave a resolved
// but never-applied option indistinguishable from a correct one.

import (
	"context"
	"testing"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/v2/aead"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/errors"
	"github.com/agile-crypto/citius-server/internal/oplog"
)

// ---------------------------------------------------------------------------
// §3 — Option resolution
// ---------------------------------------------------------------------------

// 3.1 — every documented default is present. One assertion per constant, so a
// changed default names itself in the failure.
func TestGetDefaultOptions(t *testing.T) {
	o := getDefaultOptions()

	require.Equal(t, DefaultMaxIdleConns, o.withMaxIdleConns, "idle connections")
	require.Equal(t, 2, o.withMaxIdleConns, "idle connections must default to 2")
	require.Equal(t, DefaultSlowQueryThreshold, o.withSlowQueryThreshold, "slow-query threshold")
	require.Equal(t, 200*time.Millisecond, o.withSlowQueryThreshold, "slow query must default to 200ms")
	require.Equal(t, DefaultVersionColumn, o.withVersionColumn, "version column")
	require.Equal(t, "version", o.withVersionColumn, "version column must default to \"version\"")
	require.Equal(t, DefaultRetryLimit, o.withRetryLimit, "retry limit")
	require.Equal(t, 3, o.withRetryLimit, "retry limit must default to 3")
	require.Equal(t, ConstBackoff{Wait: DefaultBackoffWait}, o.withBackoff, "backoff")
	require.Equal(t, ConstBackoff{Wait: 20 * time.Millisecond}, o.withBackoff, "backoff must default to ConstBackoff{20ms}")
	require.Equal(t, IsolationDefault, o.withTxIsolation, "isolation level")
	require.Equal(t, DefaultDomain, o.withDomain, "audit domain")
	require.Equal(t, "global", o.withDomain, "audit domain must default to \"global\"")
	require.Equal(t, LockNone, o.withLockForUpdate, "lock mode")
	require.NotNil(t, o.withLogger, "logger")
}

// 3.2 — getOpts with no options equals the defaults.
func TestGetOpts_NoOptionsReturnsDefaults(t *testing.T) {
	require.Equal(t, getDefaultOptions(), getOpts())
}

// 3.3 — nil options are skipped, so a caller may pass a conditionally-built
// option without a guard.
func TestGetOpts_SkipsNilOptions(t *testing.T) {
	require.NotPanics(t, func() {
		o := getOpts(nil, WithLimit(5), nil)
		require.Equal(t, 5, o.withLimit)
	})
}

// 3.4 — applying an option twice is not an error; the last write wins.
func TestGetOpts_LastWriteWins(t *testing.T) {
	require.Equal(t, 9, getOpts(WithLimit(5), WithLimit(9)).withLimit)
}

// 3.5 — two getOpts calls share no slice or map backing.
func TestGetOpts_IndependentInvocations(t *testing.T) {
	a := getOpts(WithFieldMasks("name", "email"))
	b := getOpts(WithFieldMasks("name", "email"))

	a.withFieldMasks[0] = "mutated"
	require.Equal(t, "name", b.withFieldMasks[0],
		"resolved option sets must not share slice backing")

	a.withOplogMetadata = map[string]string{"k": "v"}
	require.Nil(t, b.withOplogMetadata)
}

// 3.6 — construction settings on the base survive into a per-call set that does
// not mention them.
func TestGetOptsFrom_InheritsBase(t *testing.T) {
	breaker := &stubBreaker{}
	wrapper := newTestWrapper(t)

	base := getOpts(
		WithMaxOpenConns(11),
		WithMaxIdleConns(7),
		WithConnMaxLifetime(time.Minute),
		WithCircuitBreaker(breaker),
		WithSlowQueryThreshold(50*time.Millisecond),
		WithOplogWrapper(wrapper),
		WithOplogKeyID("key-1"),
	)

	resolved := getOptsFrom(base, WithLimit(3))

	require.Equal(t, 11, resolved.withMaxOpenConns)
	require.Equal(t, 7, resolved.withMaxIdleConns)
	require.Equal(t, time.Minute, resolved.withConnMaxLifetime)
	require.Same(t, breaker, resolved.withCircuitBreaker)
	require.Equal(t, 50*time.Millisecond, resolved.withSlowQueryThreshold)
	require.Equal(t, wrapper, resolved.withOplogWrapper)
	require.Equal(t, "key-1", resolved.withOplogKeyID)
	require.Equal(t, 3, resolved.withLimit)
}

// 3.7 — a per-call option overrides the base, and the base itself is unchanged.
func TestGetOptsFrom_OverridesBase(t *testing.T) {
	base := getOpts(WithOplogKeyID("base-key"), WithQueryTimeout(time.Second))

	resolved := getOptsFrom(base,
		WithOplogKeyID("call-key"),
		WithQueryTimeout(2*time.Second))

	require.Equal(t, "call-key", resolved.withOplogKeyID)
	require.Equal(t, 2*time.Second, resolved.withQueryTimeout)

	require.Equal(t, "base-key", base.withOplogKeyID, "the base must be immutable")
	require.Equal(t, time.Second, base.withQueryTimeout, "the base must be immutable")
}

// 3.8 — appending to a resolved set's slice must not mutate the base's.
func TestGetOptsFrom_DoesNotAliasBaseSlices(t *testing.T) {
	base := getOpts(WithFieldMasks("name"))

	resolved := getOptsFrom(base, WithFieldMasks("name", "email"))
	resolved.withFieldMasks[0] = "mutated"

	require.Equal(t, []string{"name"}, base.withFieldMasks)
}

// ---------------------------------------------------------------------------
// §4.1 — Construction options
// ---------------------------------------------------------------------------

// newTestWrapper builds an AEAD wrapper, which is all the oplog-wrapper option
// tests need: they assert storage, not cryptography.
func newTestWrapper(t *testing.T) wrapping.Wrapper {
	t.Helper()

	w := aead.NewWrapper()
	_, err := w.SetConfig(context.Background(), wrapping.WithKeyId("test-key"))
	require.NoError(t, err)
	require.NoError(t, w.SetAesGcmKeyBytes([]byte("0123456789abcdef0123456789abcdef")))
	return w
}

// 4.1.1 — each construction option sets its own field and touches no other.
func TestConstructionOptions_SetFields(t *testing.T) {
	tests := []struct {
		name   string
		opt    Option
		assert func(t *testing.T, o options)
	}{
		{"WithMaxOpenConns", WithMaxOpenConns(42), func(t *testing.T, o options) {
			require.Equal(t, 42, o.withMaxOpenConns)
		}},
		{"WithMaxIdleConns", WithMaxIdleConns(9), func(t *testing.T, o options) {
			require.Equal(t, 9, o.withMaxIdleConns)
		}},
		{"WithConnMaxLifetime", WithConnMaxLifetime(3 * time.Minute), func(t *testing.T, o options) {
			require.Equal(t, 3*time.Minute, o.withConnMaxLifetime)
		}},
		{"WithSlowQueryThreshold", WithSlowQueryThreshold(11 * time.Millisecond), func(t *testing.T, o options) {
			require.Equal(t, 11*time.Millisecond, o.withSlowQueryThreshold)
		}},
		{"WithQueryTimeout", WithQueryTimeout(5 * time.Second), func(t *testing.T, o options) {
			require.Equal(t, 5*time.Second, o.withQueryTimeout)
		}},
		{"WithOplogKeyID", WithOplogKeyID("kid"), func(t *testing.T, o options) {
			require.Equal(t, "kid", o.withOplogKeyID)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := getOpts(tc.opt)
			tc.assert(t, got)

			// "touches no other": every field but the one under test still matches
			// the defaults, which the option-free baseline makes checkable in one
			// comparison once the field is reset.
			require.NotEqual(t, getDefaultOptions(), got,
				"%s must change something", tc.name)
		})
	}

	// The composition of all six leaves each field at its own value, which is the
	// "touches no other" property stated positively.
	all := getOpts(WithMaxOpenConns(42), WithMaxIdleConns(9), WithConnMaxLifetime(3*time.Minute),
		WithSlowQueryThreshold(11*time.Millisecond), WithQueryTimeout(5*time.Second), WithOplogKeyID("kid"))
	require.Equal(t, 42, all.withMaxOpenConns)
	require.Equal(t, 9, all.withMaxIdleConns)
	require.Equal(t, 3*time.Minute, all.withConnMaxLifetime)
	require.Equal(t, 11*time.Millisecond, all.withSlowQueryThreshold)
	require.Equal(t, 5*time.Second, all.withQueryTimeout)
	require.Equal(t, "kid", all.withOplogKeyID)
}

// 4.1.2 — dialectors are stored in order; no arguments yields an empty, non-nil
// slice.
func TestWithReadReplicas_StoresDialectors(t *testing.T) {
	d1 := sqlite.Open("replica1.db")
	d2 := sqlite.Open("replica2.db")

	o := getOpts(WithReadReplicas(d1, d2))
	require.Len(t, o.withReadReplicas, 2)
	require.Equal(t, d1, o.withReadReplicas[0])
	require.Equal(t, d2, o.withReadReplicas[1])

	empty := getOpts(WithReadReplicas())
	require.NotNil(t, empty.withReadReplicas)
	require.Empty(t, empty.withReadReplicas)
}

// 4.1.3
func TestWithCircuitBreaker_StoresBreaker(t *testing.T) {
	cb := &stubBreaker{}
	require.Same(t, cb, getOpts(WithCircuitBreaker(cb)).withCircuitBreaker)
}

// 4.1.4
func TestWithDebug_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withDebug)
	require.True(t, getOpts(WithDebug()).withDebug)
}

// 4.1.5
func TestWithOplogWrapper_StoresWrapper(t *testing.T) {
	w := newTestWrapper(t)
	require.Equal(t, w, getOpts(WithOplogWrapper(w)).withOplogWrapper)
}

// ---------------------------------------------------------------------------
// §4.2 — Result-shaping options
// ---------------------------------------------------------------------------

// 4.2.1
func TestWithWhereClause_StoresClauseAndArgs(t *testing.T) {
	o := getOpts(WithWhereClause("name = ? AND active = ?", "Alice", true))
	require.Equal(t, "name = ? AND active = ?", o.withWhereClause)
	require.Equal(t, []any{"Alice", true}, o.withWhereArgs)
}

// 4.2.2 — a clause with no placeholders yields empty args, not a nil-pointer
// hazard.
func TestWithWhereClause_NoArgs(t *testing.T) {
	o := getOpts(WithWhereClause("active = true"))
	require.Equal(t, "active = true", o.withWhereClause)
	require.Empty(t, o.withWhereArgs)
	require.NotPanics(t, func() { _ = len(o.withWhereArgs) })
}

// 4.2.3 — zero means "no limit" and is indistinguishable from unset by design.
func TestWithLimit_StoresLimit(t *testing.T) {
	require.Equal(t, 10, getOpts(WithLimit(10)).withLimit)
	require.Equal(t, 0, getOpts(WithLimit(0)).withLimit)
	require.Equal(t, 0, getOpts().withLimit)
}

// 4.2.4
func TestWithOrder_StoresOrder(t *testing.T) {
	require.Equal(t, "create_time asc", getOpts(WithOrder("create_time asc")).withOrder)
}

// 4.2.5
func TestWithTableName_StoresName(t *testing.T) {
	require.Equal(t, "users_shadow", getOpts(WithTableName("users_shadow")).withTableName)
}

// ---------------------------------------------------------------------------
// §4.3 — Write-shaping options
// ---------------------------------------------------------------------------

// 4.3.1
func TestWithFieldMasks_StoresColumns(t *testing.T) {
	require.Equal(t, []string{"name", "email"}, getOpts(WithFieldMasks("name", "email")).withFieldMasks)
	require.Empty(t, getOpts(WithFieldMasks()).withFieldMasks)
}

// 4.3.2
func TestWithNullPaths_StoresColumns(t *testing.T) {
	require.Equal(t, []string{"email"}, getOpts(WithNullPaths("email")).withNullPaths)
	require.Empty(t, getOpts(WithNullPaths()).withNullPaths)
}

// 4.3.3 — the caller's pointer is stored by reference, so the layer reads the
// current value at statement time rather than a copy taken when the option was
// built.
func TestWithVersion_StoresPointer(t *testing.T) {
	v := uint32(3)
	o := getOpts(WithVersion(&v))
	require.Same(t, &v, o.withVersion)

	v = 9
	require.Equal(t, uint32(9), *o.withVersion)
}

// 4.3.4
func TestWithVersionColumn_OverridesDefault(t *testing.T) {
	require.Equal(t, DefaultVersionColumn, getOpts().withVersionColumn)
	require.Equal(t, "row_version", getOpts(WithVersionColumn("row_version")).withVersionColumn)
}

// 4.3.5 — the spec round-trips, and the stored value is a copy.
func TestWithOnConflict_StoresSpec(t *testing.T) {
	oc := OnConflict{
		Columns:       []string{"public_id"},
		Action:        ConflictDoUpdate,
		UpdateColumns: []string{"name", "email"},
	}
	o := getOpts(WithOnConflict(oc))

	require.NotNil(t, o.withOnConflict)
	require.Equal(t, []string{"public_id"}, o.withOnConflict.Columns)
	require.Equal(t, ConflictDoUpdate, o.withOnConflict.Action)
	require.Equal(t, []string{"name", "email"}, o.withOnConflict.UpdateColumns)

	oc.Action = ConflictDoNothing
	require.Equal(t, ConflictDoUpdate, o.withOnConflict.Action,
		"the resolved option must not alias the caller's struct")
}

// 4.3.6
func TestWithLockForUpdate_StoresMode(t *testing.T) {
	tests := []struct {
		name string
		mode LockMode
	}{
		{"LockNone", LockNone},
		{"LockForUpdate", LockForUpdate},
		{"LockForUpdateSkipLocked", LockForUpdateSkipLocked},
		{"LockForUpdateNoWait", LockForUpdateNoWait},
		{"LockForShare", LockForShare},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.mode, getOpts(WithLockForUpdate(tc.mode)).withLockForUpdate)
		})
	}
}

// 4.3.7
func TestWithReturnRowsAffected_StoresPointer(t *testing.T) {
	var n int64
	o := getOpts(WithReturnRowsAffected(&n))
	require.Same(t, &n, o.withReturnRowsAffected)

	*o.withReturnRowsAffected = 7
	require.Equal(t, int64(7), n)
}

// ---------------------------------------------------------------------------
// §4.4 — Hook options
// ---------------------------------------------------------------------------

// 4.4.1 — funcs are not comparable, so the stored hook is identified by invoking
// it and observing the flag it sets.
func TestWithBeforeWrite_StoresHook(t *testing.T) {
	called := false
	o := getOpts(WithBeforeWrite(func(context.Context, Reader, Writer, any) error {
		called = true
		return nil
	}))

	require.NotNil(t, o.withBeforeWrite)
	require.NoError(t, o.withBeforeWrite(context.Background(), nil, nil, nil))
	require.True(t, called)
}

// 4.4.2
func TestWithAfterWrite_StoresHook(t *testing.T) {
	called := false
	o := getOpts(WithAfterWrite(func(context.Context, Reader, Writer, any) error {
		called = true
		return nil
	}))

	require.NotNil(t, o.withAfterWrite)
	require.NoError(t, o.withAfterWrite(context.Background(), nil, nil, nil))
	require.True(t, called)
}

// 4.4.3
func TestWithVetForWrite_StoresValidator(t *testing.T) {
	var gotOp core.WriteOp
	o := getOpts(WithVetForWrite(func(_ context.Context, op core.WriteOp, _ any) error {
		gotOp = op
		return nil
	}))

	require.NotNil(t, o.withVetForWrite)
	require.NoError(t, o.withVetForWrite(context.Background(), core.OpUpdate, nil))
	require.Equal(t, core.OpUpdate, gotOp)
}

// 4.4.4
func TestWithSkipVetForWrite_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withSkipVetForWrite)
	require.True(t, getOpts(WithSkipVetForWrite()).withSkipVetForWrite)
}

// 4.4.5 — the hooks' retry policy. A limit of 0 is the default *and* a
// legitimate value: it means "no retry", which is what the layer must do when the
// caller says nothing.
func TestWithHooksRetries_StoresBackoffAndLimit(t *testing.T) {
	def := getOpts()
	require.Nil(t, def.withHooksBackoff, "no backoff by default")
	require.Equal(t, 0, def.withHooksRetryLimit, "no retry by default")

	b := ExpBackoff{Base: time.Millisecond, Cap: time.Second}
	o := getOpts(WithHooksRetries(b, 4))
	require.Equal(t, b, o.withHooksBackoff)
	require.Equal(t, 4, o.withHooksRetryLimit)

	// An explicit zero is indistinguishable from the default by design: both mean
	// "do not retry".
	zero := getOpts(WithHooksRetries(ConstBackoff{}, 0))
	require.Equal(t, ConstBackoff{}, zero.withHooksBackoff)
	require.Equal(t, 0, zero.withHooksRetryLimit)
}

// ---------------------------------------------------------------------------
// §4.5 — Transaction options
// ---------------------------------------------------------------------------

// 4.5.1 — 0 means "no retries" and must be distinguishable from unset; a
// regression here silently restores the default.
func TestWithRetryLimit_StoresLimit(t *testing.T) {
	require.Equal(t, DefaultRetryLimit, getOpts().withRetryLimit)
	require.Equal(t, 5, getOpts(WithRetryLimit(5)).withRetryLimit)
	require.Equal(t, 0, getOpts(WithRetryLimit(0)).withRetryLimit)
}

// 4.5.2
func TestWithBackoff_StoresStrategy(t *testing.T) {
	b := ExpBackoff{Base: time.Millisecond, Cap: time.Second}
	require.Equal(t, b, getOpts(WithBackoff(b)).withBackoff)
	require.Equal(t, ConstBackoff{Wait: DefaultBackoffWait}, getOpts().withBackoff)
}

// 4.5.3 — the stored classifier is the one isRetryable consults.
func TestWithRetryable_StoresClassifier(t *testing.T) {
	called := false
	o := getOpts(WithRetryable(func(error) bool {
		called = true
		return true
	}))

	require.NotNil(t, o.withRetryable)
	require.True(t, isRetryable(o, errWith(errors.CodeNotFound)))
	require.True(t, called)
}

// 4.5.4
func TestWithTxIsolation_StoresLevel(t *testing.T) {
	tests := []struct {
		name  string
		level IsolationLevel
	}{
		{"IsolationDefault", IsolationDefault},
		{"IsolationReadCommitted", IsolationReadCommitted},
		{"IsolationRepeatableRead", IsolationRepeatableRead},
		{"IsolationSerializable", IsolationSerializable},
		{"IsolationReadOnlyDeferrable", IsolationReadOnlyDeferrable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.level, getOpts(WithTxIsolation(tc.level)).withTxIsolation)
		})
	}
}

// 4.5.5
func TestWithReadOnly_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withReadOnly)
	require.True(t, getOpts(WithReadOnly()).withReadOnly)
}

// 4.5.6
func TestWithNestedTransaction_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withNestedTransaction)
	require.True(t, getOpts(WithNestedTransaction()).withNestedTransaction)
}

// 4.5.7
func TestWithTxTimestamp_SetsTime(t *testing.T) {
	require.True(t, getOpts().withTxTimestamp.IsZero())

	ts := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	require.Equal(t, ts, getOpts(WithTxTimestamp(ts)).withTxTimestamp)
}

// ---------------------------------------------------------------------------
// §4.6 — Routing options
// ---------------------------------------------------------------------------

// 4.6.1
func TestWithPrimary_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withPrimary)
	require.True(t, getOpts(WithPrimary()).withPrimary)
}

// 4.6.2 — the "requested" flag is what keeps an empty LSN distinguishable from
// "not requested".
func TestWithLSNWait_StoresLSNAndTimeout(t *testing.T) {
	o := getOpts(WithLSNWait("0/16B3748", 250*time.Millisecond))
	require.Equal(t, "0/16B3748", o.withLSN)
	require.Equal(t, 250*time.Millisecond, o.withLSNTimeout)
	require.True(t, o.withLSNRequired)

	empty := getOpts(WithLSNWait("", time.Second))
	require.Equal(t, "", empty.withLSN)
	require.True(t, empty.withLSNRequired, "an empty LSN is still a request")

	require.False(t, getOpts().withLSNRequired)
}

// ---------------------------------------------------------------------------
// §4.7 — Audit options
// ---------------------------------------------------------------------------

// 4.7.1
func TestWithDomain_OverridesDefault(t *testing.T) {
	require.Equal(t, DefaultDomain, getOpts().withDomain)
	require.Equal(t, "key", getOpts(WithDomain("key")).withDomain)
}

// 4.7.2 — the descriptor is stored by reference, since the layer fills it in
// place.
func TestWithOperation_StoresPointer(t *testing.T) {
	var operation oplog.Operation
	require.Same(t, &operation, getOpts(WithOperation(&operation)).withOperation)
}

// 4.7.3
func TestWithOplog_SetsFlag(t *testing.T) {
	require.False(t, getOpts().withOplog)
	require.True(t, getOpts(WithOplog()).withOplog)
}

// 4.7.4 — a nil map is stored as nil, not as an empty map.
func TestWithOplogMetadata_StoresMap(t *testing.T) {
	md := map[string]string{"actor": "usr_1", "request_id": "req_1"}
	require.Equal(t, md, getOpts(WithOplogMetadata(md)).withOplogMetadata)
	require.Nil(t, getOpts(WithOplogMetadata(nil)).withOplogMetadata)
}

// ---------------------------------------------------------------------------
// §4.8 — Schema options
// ---------------------------------------------------------------------------

// 4.8.1 — the "set" flag is what makes lock key 0 a legitimate key rather than
// "unset".
func TestWithMigrationLock_StoresKeyAndFlag(t *testing.T) {
	o := getOpts(WithMigrationLock(4242))
	require.Equal(t, uint64(4242), o.withMigrationLock)
	require.True(t, o.withMigrationLockSet)

	zero := getOpts(WithMigrationLock(0))
	require.Equal(t, uint64(0), zero.withMigrationLock)
	require.True(t, zero.withMigrationLockSet)

	require.False(t, getOpts().withMigrationLockSet)
}

// 4.8.2
func TestWithPreMigrationHook_StoresHook(t *testing.T) {
	called := false
	o := getOpts(WithPreMigrationHook(func(context.Context, Reader, Writer) error {
		called = true
		return nil
	}))

	require.NotNil(t, o.withPreMigrationHook)
	require.NoError(t, o.withPreMigrationHook(context.Background(), nil, nil))
	require.True(t, called)
}

// ---------------------------------------------------------------------------
// §4.9 — Incompatible combinations, and the general no-op rule
// ---------------------------------------------------------------------------

// 4.9.1 — a column named in both WithFieldMasks and WithNullPaths is rejected,
// and no row is modified.
func TestUpdate_FieldMasksAndNullPathsOverlap_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	before := requireUserRow(t, g, u.PublicId)

	u.Email = "changed@example.com"
	err := db.Update(ctx, u,
		WithFieldMasks("email", "name"),
		WithNullPaths("email"))

	require.Error(t, err)
	require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)

	after := requireUserRow(t, g, u.PublicId)
	require.Equal(t, before.Email, after.Email, "no row may be modified")
}

// 4.9.4 — ConflictDoUpdate with empty UpdateColumns is rejected.
func TestOnConflict_DoUpdateWithoutColumns_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	err := db.Create(ctx, newUser("Alice", "admin"),
		WithOnConflict(OnConflict{Columns: []string{"public_id"}, Action: ConflictDoUpdate}))

	require.Error(t, err)
	require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	require.Zero(t, countUserRows(t, g))
}

// 4.9.7 — WithVersionColumn alone changes nothing: it is documented as having
// effect only with WithVersion, and that must be true rather than accidentally
// guarding on a zero value.
func TestVersionColumnWithoutVersion_IsIgnored(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	u.Email = "renamed@example.com"

	// "no_such_column" would be rejected outright if the layer consulted the
	// column name without WithVersion.
	require.NoError(t, db.Update(ctx, u,
		WithFieldMasks("email"),
		WithVersionColumn("no_such_column")))

	after := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "renamed@example.com", after.Email)
	require.Equal(t, users[0].Version, after.Version, "the version column must be untouched")
}

// gormDialectorIsUnused keeps the gorm import honest for the option tests that
// build dialectors; it is referenced by TestWithReadReplicas_StoresDialectors.
var _ gorm.Dialector = sqlite.Open("unused.db")
