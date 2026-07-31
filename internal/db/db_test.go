package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	stderrors "errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"

	pbs "github.com/agile-crypto/citius-server/gen/go/server/store"
)

// ---------------------------------------------------------------------------
// Local test helpers
// ---------------------------------------------------------------------------

// testRetryableErr simulates a transient database conflict that isRetryable() should
// recognise as retryable.
//
// NOTE: This is a placeholder error used because gorm.io/driver/sqlite (and therefore
// mattn/go-sqlite3) is not yet in go.mod.  Once it is, replace all usages of
// testRetryableErr with mattn/go-sqlite3.ErrNoExtended(5) (SQLITE_BUSY) so that
// isRetryable() uses the real driver error type rather than any string heuristic.
type testRetryableErr struct{}

func (testRetryableErr) Error() string { return "database is locked" }

var oplogKeyID = "oplog-key"

// oplogKey is the HMAC-SHA256 signing key used in oplog-related tests.
// Must be exactly 32 bytes so it is a valid HMAC-SHA256 key.
var oplogKey = []byte("this-is-a-test-oplog-key-32-bytes!")

// mac and verify function for tests
func macFn(_ context.Context, keyID string, data []byte) ([]byte, string, error) {
	if keyID != oplogKeyID {
		return nil, "", fmt.Errorf("unexpected keyID: %s", keyID)
	}
	// Testing uses HMAC-SHA256
	return hmac.New(sha256.New, oplogKey).Sum(data), "HMAC-SHA256", nil
}

func verifyMacFn(_ context.Context, keyID string, data []byte, mac []byte) error {
	if keyID != oplogKeyID {
		return fmt.Errorf("unexpected keyID: %s", keyID)
	}
	expectedMac := hmac.New(sha256.New, oplogKey).Sum(data)
	ok := hmac.Equal(mac, expectedMac)
	if !ok {
		return fmt.Errorf("MAC verification failed")
	}
	return nil
}

// ---------------------------------------------------------------------------
// §2 — DB construction and lifecycle
// ---------------------------------------------------------------------------

func TestNew_Success(t *testing.T) {
	d := setupDB(t)
	require.NotNil(t, d)
}

func TestNew_WithOptions(t *testing.T) {
	d := setupDB(t,
		WithSlowQueryThreshold(500*time.Millisecond),
		WithMaxOpenConns(10),
		WithMaxIdleConns(5),
		WithConnMaxLifetime(30*time.Minute),
	)
	// White-box: confirm the resolved options were stored on the struct.
	assert.Equal(t, 500*time.Millisecond, d.opts.withSlowQueryThreshold)
	assert.Equal(t, 10, d.opts.withMaxOpenConns)
	assert.Equal(t, 5, d.opts.withMaxIdleConns)
	assert.Equal(t, 30*time.Minute, d.opts.withConnMaxLifetime)
}

func TestNew_PingCalledOnOpen(t *testing.T) {
	// New() must verify connectivity before returning.
	// The DB returned by setupDB is live — Ping must return nil immediately.
	d := setupDB(t)
	require.NoError(t, d.Ping(context.Background()))
}

func TestDB_Ping_Healthy(t *testing.T) {
	d := setupDB(t)
	require.NoError(t, d.Ping(context.Background()))
}

func TestDB_Close_ReleasesConnections(t *testing.T) {
	d := setupDB(t)
	require.NoError(t, d.Close())
	// After Close, Ping must return an error because the underlying connection is gone.
	err := d.Ping(context.Background())
	require.Error(t, err)
}

func TestDB_Escape_CallsFn(t *testing.T) {
	d := setupDB(t)

	called := 0
	err := d.Escape(func(g *gorm.DB, _ ...Option) error {
		called++
		assert.NotNil(t, g, "Escape must pass a non-nil *gorm.DB to fn")
		return nil
	})

	require.NoError(t, err)
	assert.Equal(t, 1, called, "fn must be called exactly once")
}

func TestDB_Escape_PropagatesError(t *testing.T) {
	d := setupDB(t)

	sentinel := stderrors.New("escape-fn-error")
	err := d.Escape(func(_ *gorm.DB, _ ...Option) error {
		return sentinel
	})

	require.Error(t, err)
	// The sentinel error (or its wrapped form) must be present in the chain.
	assert.True(t,
		stderrors.Is(err, sentinel) || err.Error() == sentinel.Error(),
		"Escape must propagate the fn error; got: %v", err)
}

func TestDB_Migrator_ReturnsNonNil(t *testing.T) {
	d := setupDB(t)
	m := d.Migrator()
	require.NotNil(t, m)
}

// ---------------------------------------------------------------------------
// §3 — LookupByID / SearchWhere
// ---------------------------------------------------------------------------

func TestLookupByID_Found(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	var got User
	require.NoError(t, d.LookupByID(ctx, &got, u.PublicId))
	assert.Equal(t, u.PublicId, got.PublicId)
	assert.Equal(t, "Alice", got.Name)
	assert.Equal(t, u.Email, got.Email)
}

func TestLookupByID_NotFound(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	var got User
	err := d.LookupByID(ctx, &got, "usr_does_not_exist")
	require.True(t, errors.IsNotFound(err))
}

func TestLookupByID_WithWhereClause_Match(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	var got User
	err := d.LookupByID(ctx, &got, u.PublicId,
		WithWhereClause("name = ?", "Alice"))
	require.NoError(t, err)
	assert.Equal(t, u.PublicId, got.PublicId)
}

func TestLookupByID_WithWhereClause_Mismatch(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	// Correct PK but wrong name in the extra predicate — must be not-found.
	var got User
	err := d.LookupByID(ctx, &got, u.PublicId,
		WithWhereClause("name = ?", "NotAlice"))
	require.True(t, errors.IsNotFound(err))
}

func TestSearchWhere_ReturnsMatching(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	mustCreateUser(t, d, newUser("Alice"))
	mustCreateUser(t, d, newUser("Alice"))
	mustCreateUser(t, d, newUser("Bob"))

	var got []*User
	require.NoError(t, d.SearchWhere(ctx, &got, "name = ?", []any{"Alice"}))
	assert.Len(t, got, 2)
	for _, u := range got {
		assert.Equal(t, "Alice", u.Name)
	}
}

func TestSearchWhere_EmptyResult(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	// No rows match — must return nil error and an empty slice.
	var got []*User
	err := d.SearchWhere(ctx, &got, "name = ?", []any{"NoSuchName"})
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestSearchWhere_ReturnsAll_NoFilter(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	mustCreateUser(t, d, newUser("Alice"))
	mustCreateUser(t, d, newUser("Bob"))
	mustCreateUser(t, d, newUser("Carol"))

	var got []*User
	require.NoError(t, d.SearchWhere(ctx, &got, "1 = 1", nil))
	assert.Len(t, got, 3)
}

// ---------------------------------------------------------------------------
// §4 — Create
// ---------------------------------------------------------------------------

func TestCreate_InsertsRow(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	require.NoError(t, d.Create(ctx, u))

	got := requireUser(t, d, u.PublicId)
	assert.Equal(t, "Alice", got.Name)
	assert.Equal(t, u.Email, got.Email)
}

func TestCreate_DuplicatePrimaryKey_AlreadyExists(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	require.NoError(t, d.Create(ctx, u))

	// Second insert with the same primary key must return CodeAlreadyExists.
	err := d.Create(ctx, u)
	require.True(t, errors.IsAlreadyExists(err))
}

func TestCreate_WithBeforeWrite_AbortOnError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	sentinel := stderrors.New("before-write abort")
	u := newUser("Alice")

	err := d.Create(ctx, u,
		WithBeforeWrite(func(any) error { return sentinel }))

	// Create must fail and the row must not have been written.
	require.Error(t, err)
	requireUserGone(t, d, u.PublicId)
}

func TestCreate_WithBeforeWrite_CalledOnSuccess(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	calls := 0
	u := newUser("Alice")

	require.NoError(t, d.Create(ctx, u, WithBeforeWrite(func(v any) error {
		calls++
		assert.Equal(t, u, v, "BeforeWrite must receive the model being written")
		return nil
	})))

	assert.Equal(t, 1, calls, "BeforeWrite hook must be called exactly once")
}

func TestCreate_WithAfterWrite_CalledOnSuccess(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	calls := 0
	u := newUser("Alice")

	require.NoError(t, d.Create(ctx, u,
		WithAfterWrite(func(any) error { calls++; return nil })))

	assert.Equal(t, 1, calls, "AfterWrite hook must be called exactly once")
}

func TestCreate_WithAfterWrite_NotCalledOnError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	afterCalls := 0
	u := newUser("Alice")

	// BeforeWrite aborts → Create fails → AfterWrite must NOT be called.
	_ = d.Create(ctx, u,
		WithBeforeWrite(func(any) error { return stderrors.New("abort") }),
		WithAfterWrite(func(any) error { afterCalls++; return nil }),
	)

	assert.Equal(t, 0, afterCalls,
		"AfterWrite must not be called when Create fails before the INSERT")
}

func TestCreate_VetForWrite_CalledAndRejectsInvalid(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	// User with an empty Name — VetForWrite rejects it.
	u := &User{}
	u.PublicId = "usr_invalid_vet"

	err := d.Create(ctx, u)
	require.True(t, errors.IsInvalidArgument(err))
	requireUserGone(t, d, u.PublicId)
}

func TestCreate_WithSkipVetForWrite(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	// alwaysInvalidUser.VetForWrite always returns an error.
	uInvalid := &alwaysInvalidUser{User: *newUser("Alice")}

	// Without skip: must fail because VetForWrite rejects it.
	err := d.Create(ctx, uInvalid)
	require.Error(t, err,
		"Create must fail for alwaysInvalidUser when VetForWrite is not skipped")

	// With skip: must succeed even though VetForWrite would reject the model.
	uSkip := &alwaysInvalidUser{User: *newUser("Bob")}
	err = d.Create(ctx, uSkip, WithSkipVetForWrite())
	require.NoError(t, err,
		"Create must succeed when WithSkipVetForWrite is set")
}

func TestCreate_WithOperation_FillsOperationCorrectly(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	op := &pbs.Operation{}
	require.NoError(t, d.Create(ctx, u, WithOperation(op)))

	require.Equal(t, pbs.OpType_OP_TYPE_CREATE, op.OpType)
	require.Equal(t, u.TableName(), op.TypeName)
	userProto, err := proto.Marshal(u)
	require.NoError(t, err)
	require.Equal(t, userProto, op.Value)
}

func TestCreate_WithOperationAndOplogFails(t *testing.T) {
	d := setupDB(t, WithOplogKeyID(oplogKeyID))
	ctx := context.Background()
	u := newUser("Alice")
	op := &pbs.Operation{}
	err := d.Create(ctx, u, WithOperation(op), WithOplog())
	require.Error(t, err, "Create must fail when Operation and Oplog options are used together")
}

func TestCreate_WithOplog_WritesOplogEntry(t *testing.T) {
	var testCases = []struct {
		name   string
		domain string
	}{
		{
			name:   "WithOplog writes entry with default domain",
			domain: "",
		},
		{
			name:   "WithDomain sets the domain of the OplogEntry",
			domain: "testdomain",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d := setupDB(t, WithOplogKeyID(oplogKeyID))
			ctx := context.Background()

			u := newUser("Alice")
			opts := []Option{WithOplog()}
			if tc.domain != "" {
				opts = append(opts, WithDomain(tc.domain))
			}
			err := d.Create(ctx, u, opts...)
			require.NoError(t, err, "Create must succeed when oplog options are valid")

			var entries []OplogEntry
			require.NoError(t, d.underlying.Find(&entries).Error)
			require.Len(t, entries, 1)
			entry := entries[0]
			// Domain should match
			if tc.domain != "" {
				require.Equal(t, tc.domain, entry.Domain)
			} else {
				require.Equal(t, DefaultDomain, entry.Domain)
			}
			// Mac should verify correctly
			err = entry.verifyMAC(ctx, verifyMacFn)
			require.NoError(t, err, "OplogEntry MAC must verify correctly")

			// // Operations content should match
			// ops := &pbs.Operations{}
			// require.NoError(t, proto.Unmarshal(entry.Operations, ops), "OplogEntry operations must unmarshal correctly")
			// require.Len(t, ops.Ops, 1, "OplogEntry must contain exactly one operation")
			// assert.Equal(t, pbs.OpType_OP_TYPE_CREATE, ops.Ops[0].OpType)
			// assert.Equal(t, u.TableName(), ops.Ops[0].TypeName)
			// userProto, err := proto.Marshal(u)
			// require.NoError(t, err)
			// assert.Equal(t, userProto, ops.Ops[0].Value)
		})
	}
}

func TestCreate_WithTableName_OverridesTable(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	// Provision an alternate table with the same schema as users.
	require.NoError(t, d.underlying.Exec(`
		CREATE TABLE IF NOT EXISTS alt_users (
			public_id  TEXT PRIMARY KEY NOT NULL,
			name       TEXT NOT NULL,
			email      TEXT,
			version    INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`).Error)

	u := newUser("Alt-Alice")
	require.NoError(t, d.Create(ctx, u, WithTableName("alt_users")))

	// Row must be present in alt_users.
	var altRow User
	require.NoError(t,
		d.underlying.Table("alt_users").
			Where("public_id = ?", u.PublicId).First(&altRow).Error)
	assert.Equal(t, "Alt-Alice", altRow.Name)

	// Row must NOT appear in the normal users table.
	requireUserGone(t, d, u.PublicId)
}

// ---------------------------------------------------------------------------
// §5 — Update
// ---------------------------------------------------------------------------

func TestUpdate_ModifiesRow(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	u.Name = "Alicia"
	require.NoError(t, d.Update(ctx, u))

	got := requireUser(t, d, u.PublicId)
	assert.Equal(t, "Alicia", got.Name)
}

func TestUpdate_NotFound(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	ghost := newUser("Ghost")
	err := d.Update(ctx, ghost)
	require.True(t, errors.IsNotFound(err))
}

func TestUpdate_WithColumns_RestrictsUpdate(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	u.Email = "alice@original.com"
	mustCreateUser(t, d, u)

	// Attempt to update both name and email but restrict to name only.
	u.Name = "Bob"
	u.Email = "bob@changed.com"
	require.NoError(t, d.Update(ctx, u, WithColumns("name")))

	got := requireUser(t, d, u.PublicId)
	assert.Equal(t, "Bob", got.Name)
	assert.Equal(t, "alice@original.com", got.Email,
		"email must not change when WithColumns restricts the UPDATE to name only")
}

func TestUpdate_WithWhereClause_MatchingVersion(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	u.Version = 1
	mustCreateUser(t, d, u)

	u.Version = 2
	require.NoError(t, d.Update(ctx, u, WithWhereClause("version = ?", 1)))

	got := requireUser(t, d, u.PublicId)
	assert.Equal(t, 2, got.Version)
}

func TestUpdate_WithWhereClause_StaleVersion(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	u.Version = 1
	mustCreateUser(t, d, u)

	// Stale version — no rows match the predicate.
	u.Version = 2
	err := d.Update(ctx, u, WithWhereClause("version = ?", 99))
	require.True(t, errors.IsNotFound(err))
}

func TestUpdate_WithBeforeWrite_AbortOnError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)
	originalName := u.Name

	u.Name = "Bob"
	err := d.Update(ctx, u,
		WithBeforeWrite(func(any) error { return stderrors.New("hook abort") }))
	require.Error(t, err)

	got := requireUser(t, d, u.PublicId)
	assert.Equal(t, originalName, got.Name,
		"row must be unchanged when BeforeWrite aborts the UPDATE")
}

func TestUpdate_WithAfterWrite_CalledOnSuccess(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	calls := 0
	u.Name = "Alicia"
	require.NoError(t, d.Update(ctx, u,
		WithAfterWrite(func(any) error { calls++; return nil })))

	assert.Equal(t, 1, calls)
}

func TestUpdate_WithOperation_FillsOperationCorrectly(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	u.Name = "Alicia"
	op := &pbs.Operation{}
	err := d.Update(ctx, u, WithOperation(op))
	require.NoError(t, err, "Update must succeed when oplog options are valid")

	require.Equal(t, pbs.OpType_OP_TYPE_UPDATE, op.OpType)
	require.Equal(t, u.TableName(), op.TypeName)
	userProto, err := proto.Marshal(u)
	require.NoError(t, err)
	require.Equal(t, userProto, op.Value)
}

func TestUpdate_WithOperationAndOplogFails(t *testing.T) {
	d := setupDB(t, WithOplogKeyID(oplogKeyID))
	ctx := context.Background()
	u := newUser("Alice")
	mustCreateUser(t, d, u)

	u.Name = "Alicia"
	op := &pbs.Operation{}
	err := d.Update(ctx, u, WithOperation(op), WithOplog())
	require.Error(t, err, "Update must fail when Operation and Oplog options are used together")
}

func TestUpdate_WithOplog_WritesOplogEntry(t *testing.T) {
	var testCases = []struct {
		name   string
		domain string
	}{
		{
			name:   "WithOplog writes entry with default domain",
			domain: "",
		},
		{
			name:   "WithDomain sets the domain of the OplogEntry",
			domain: "testdomain",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d := setupDB(t, WithOplogKeyID(oplogKeyID))
			ctx := context.Background()

			u := newUser("Alice")
			mustCreateUser(t, d, u)

			opts := []Option{WithOplog()}
			if tc.domain != "" {
				// Add expected domain as option
				opts = append(opts, WithDomain(tc.domain))
			}
			u.Name = "Alicia"
			err := d.Update(ctx, u, opts...)
			require.NoError(t, err, "Update must succeed when oplog options are valid")

			var entries []OplogEntry
			require.NoError(t, d.underlying.Find(&entries).Error)
			require.Len(t, entries, 1)
			entry := entries[0]
			// Domain should match
			if tc.domain != "" {
				require.Equal(t, tc.domain, entry.Domain)
			} else {
				require.Equal(t, DefaultDomain, entry.Domain)
			}
			// Mac should verify correctly
			err = entry.verifyMAC(ctx, verifyMacFn)
			require.NoError(t, err, "OplogEntry MAC must verify correctly")

			// // Operations content should match
			// ops := &pbs.Operations{}
			// require.NoError(t, proto.Unmarshal(entry.Operations, ops), "OplogEntry operations must unmarshal correctly")
			// require.Len(t, ops.Ops, 1, "OplogEntry must contain exactly one operation")
			// assert.Equal(t, pbs.OpType_OP_TYPE_UPDATE, ops.Ops[0].OpType)
			// assert.Equal(t, u.TableName(), ops.Ops[0].TypeName)
			// userProto, err := proto.Marshal(u)
			// require.NoError(t, err)
			// assert.Equal(t, userProto, ops.Ops[0].Value)
		})
	}
}

// ---------------------------------------------------------------------------
// §6 — Delete
// ---------------------------------------------------------------------------

func TestDelete_RemovesRow(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	require.NoError(t, d.Delete(ctx, u))
	requireUserGone(t, d, u.PublicId)
}

func TestDelete_NotFound(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	ghost := newUser("Ghost")
	err := d.Delete(ctx, ghost)
	require.True(t, errors.IsNotFound(err))
}

func TestDelete_WithBeforeWrite_AbortOnError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	err := d.Delete(ctx, u,
		WithBeforeWrite(func(any) error { return stderrors.New("hook abort") }))
	require.Error(t, err)

	// Row must still exist because the DELETE was aborted.
	requireUser(t, d, u.PublicId)
}

func TestDelete_WithAfterWrite_CalledOnSuccess(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)

	calls := 0
	require.NoError(t, d.Delete(ctx, u,
		WithAfterWrite(func(any) error { calls++; return nil })))

	assert.Equal(t, 1, calls)
}

func TestDelete_WithOperation_FillsOperationCorrectly(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	mustCreateUser(t, d, u)
	op := &pbs.Operation{}
	err := d.Delete(ctx, u, WithOperation(op))
	require.NoError(t, err, "Delete must succeed when oplog options are valid")

	require.Equal(t, pbs.OpType_OP_TYPE_DELETE, op.OpType)
	require.Equal(t, u.TableName(), op.TypeName)
	userProto, err := proto.Marshal(u)
	require.NoError(t, err)
	require.Equal(t, userProto, op.Value)
}

func TestDelete_WithOperationAndOplogFails(t *testing.T) {
	d := setupDB(t, WithOplogKeyID(oplogKeyID))
	ctx := context.Background()
	u := newUser("Alice")
	mustCreateUser(t, d, u)

	op := &pbs.Operation{}
	err := d.Delete(ctx, u, WithOperation(op), WithOplog())
	require.Error(t, err, "Delete must fail when Operation and Oplog options are used together")
}

func TestDelete_WithOplog_WritesOplogEntry(t *testing.T) {
	var testCases = []struct {
		name   string
		domain string
	}{
		{
			name:   "WithOplog writes entry with default domain",
			domain: "",
		},
		{
			name:   "WithDomain sets the domain of the OplogEntry",
			domain: "testdomain",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d := setupDB(t, WithOplogKeyID(oplogKeyID))
			ctx := context.Background()

			u := newUser("Alice")
			mustCreateUser(t, d, u)

			opts := []Option{WithOplog()}
			if tc.domain != "" {
				// Add expected domain as option
				opts = append(opts, WithDomain(tc.domain))
			}
			u.Name = "Alicia"
			err := d.Delete(ctx, u, opts...)
			require.NoError(t, err, "Delete must succeed when oplog options are valid")

			var entries []OplogEntry
			require.NoError(t, d.underlying.Find(&entries).Error)
			require.Len(t, entries, 1)
			entry := entries[0]
			// Domain should match
			if tc.domain != "" {
				require.Equal(t, tc.domain, entry.Domain)
			} else {
				require.Equal(t, DefaultDomain, entry.Domain)
			}
			// Mac should verify correctly
			err = entry.verifyMAC(ctx, verifyMacFn)
			require.NoError(t, err, "OplogEntry MAC must verify correctly")

			// // Operations content should match
			// ops := &pbs.Operations{}
			// require.NoError(t, proto.Unmarshal(entry.Operations, ops), "OplogEntry operations must unmarshal correctly")
			// require.Len(t, ops.Ops, 1, "OplogEntry must contain exactly one operation")
			// assert.Equal(t, pbs.OpType_OP_TYPE_DELETE, ops.Ops[0].OpType)
			// assert.Equal(t, u.TableName(), ops.Ops[0].TypeName)
			// userProto, err := proto.Marshal(u)
			// require.NoError(t, err)
			// assert.Equal(t, userProto, ops.Ops[0].Value)
		})
	}
}

// ---------------------------------------------------------------------------
// §7 — DeleteWhere
// ---------------------------------------------------------------------------

func TestDeleteWhere_RemovesMatchingRows(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	r1 := newRole("admin")
	r2 := newRole("admin")
	r3 := newRole("viewer")
	mustCreateRole(t, d, r1)
	mustCreateRole(t, d, r2)
	mustCreateRole(t, d, r3)

	require.NoError(t, d.DeleteWhere(ctx, &Role{}, "name = ?", []any{"admin"}))

	var remaining []Role
	require.NoError(t, d.underlying.Find(&remaining).Error)
	require.Len(t, remaining, 1)
	assert.Equal(t, "viewer", remaining[0].Name)
}

func TestDeleteWhere_NoMatchIsNotError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	// No matching rows — must return nil (zero rows deleted is not an error).
	err := d.DeleteWhere(ctx, &Role{}, "name = ?", []any{"nonexistent"})
	require.NoError(t, err)
}

func TestDeleteWhere_DoesNotInvokeHooks(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	r := newRole("admin")
	mustCreateRole(t, d, r)

	beforeCalls, afterCalls := 0, 0
	require.NoError(t, d.DeleteWhere(ctx, &Role{}, "name = ?", []any{"admin"},
		WithBeforeWrite(func(any) error { beforeCalls++; return nil }),
		WithAfterWrite(func(any) error { afterCalls++; return nil }),
	))

	assert.Equal(t, 0, beforeCalls, "BeforeWrite must not be called by DeleteWhere")
	assert.Equal(t, 0, afterCalls, "AfterWrite must not be called by DeleteWhere")
}

// ---------------------------------------------------------------------------
// §8 — DoTx and transactions
// ---------------------------------------------------------------------------

func TestDoTx_Commit(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		return w.Create(ctx, u)
	})
	require.NoError(t, err)

	// Row must be visible outside the transaction after commit.
	requireUser(t, d, u.PublicId)
}

func TestDoTx_Rollback_HandlerError(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	sentinel := stderrors.New("handler error triggers rollback")

	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		if createErr := w.Create(ctx, u); createErr != nil {
			return createErr
		}
		return sentinel
	})

	require.Error(t, err)
	// The row must NOT be visible — the transaction was rolled back.
	requireUserGone(t, d, u.PublicId)
}

func TestDoTx_MultipleWrites_Atomic(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	r := newRole("admin")

	// Handler succeeds — both rows must be committed.
	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		return w.Create(ctx, r)
	})
	require.NoError(t, err)

	requireUser(t, d, u.PublicId)

	var roles []Role
	require.NoError(t, d.underlying.Where("public_id = ?", r.PublicId).Find(&roles).Error)
	assert.Len(t, roles, 1)
}

func TestDoTx_MultipleWrites_Atomic_Rollback(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")
	r := newRole("admin")

	// Handler creates both rows then rolls back — neither must be visible.
	_ = d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		_ = w.Create(ctx, u)
		_ = w.Create(ctx, r)
		return stderrors.New("rollback")
	})

	requireUserGone(t, d, u.PublicId)

	var roles []Role
	require.NoError(t, d.underlying.Where("public_id = ?", r.PublicId).Find(&roles).Error)
	assert.Empty(t, roles)
}

func TestDoTx_HandlerReceivesTransactionalReaderWriter(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	u := newUser("Alice")

	err := d.DoTx(ctx, func(ctx context.Context, r Reader, w Writer) error {
		// Write inside the transaction.
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		// The uncommitted row must be visible to reads within the same transaction.
		var got User
		if err := r.LookupByID(ctx, &got, u.PublicId); err != nil {
			return fmt.Errorf("intra-transaction read failed: %w", err)
		}
		if got.Name != u.Name {
			return fmt.Errorf("intra-transaction read: expected name %q, got %q",
				u.Name, got.Name)
		}
		return nil
	})
	require.NoError(t, err)
}

func TestDoTx_RetryOnRetryableError(t *testing.T) {
	// NOTE: testRetryableErr is a placeholder until gorm.io/driver/sqlite is in go.mod.
	// Replace with mattn/go-sqlite3.ErrNoExtended(5) once the driver is added so that
	// isRetryable() detects it via the real driver type.
	d := setupDB(t)
	ctx := context.Background()

	var calls atomic.Int32
	u := newUser("Alice")

	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		n := calls.Add(1)
		if n == 1 {
			// First attempt: return a retryable error to trigger a retry.
			return testRetryableErr{}
		}
		return w.Create(ctx, u)
	}, WithRetryLimit(3), WithBackoff(ConstBackoff{Wait: 1 * time.Millisecond}))

	require.NoError(t, err)
	assert.Equal(t, int32(2), calls.Load(),
		"handler must be called twice: once returning the retryable error, once succeeding")
	requireUser(t, d, u.PublicId)
}

func TestDoTx_ExhaustsRetryLimit(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	var calls atomic.Int32

	err := d.DoTx(ctx, func(_ context.Context, _ Reader, _ Writer) error {
		calls.Add(1)
		return testRetryableErr{} // always fail with a retryable error
	}, WithRetryLimit(2), WithBackoff(ConstBackoff{Wait: 1 * time.Millisecond}))

	// Must return CodeUnavailable after exhausting all retry attempts.
	require.True(t, errors.IsUnavailable(err))
	// Initial attempt + 2 retries = 3 total invocations.
	assert.Equal(t, int32(3), calls.Load(),
		"handler must be called 1 (initial) + WithRetryLimit(2) = 3 times total")
}

func TestDoTx_ContextCancelledDuringRetry(t *testing.T) {
	d := setupDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32

	err := d.DoTx(ctx, func(_ context.Context, _ Reader, _ Writer) error {
		n := calls.Add(1)
		if n == 1 {
			// Cancel the context so that DoTx cannot sleep and retry.
			cancel()
		}
		return testRetryableErr{}
	}, WithRetryLimit(5), WithBackoff(ConstBackoff{Wait: 20 * time.Millisecond}))

	// DoTx must stop retrying once the context is cancelled.
	require.Error(t, err)
	assert.LessOrEqual(t, calls.Load(), int32(2),
		"handler must not be called more than once after context cancellation")
}

func TestDoTx_WithBackoff_ConstBackoff(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	const wait = 5 * time.Millisecond
	var calls atomic.Int32
	start := time.Now()

	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		n := calls.Add(1)
		if n == 1 {
			return testRetryableErr{}
		}
		return w.Create(ctx, newUser("Alice"))
	}, WithRetryLimit(1), WithBackoff(ConstBackoff{Wait: wait}))

	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, elapsed, wait,
		"DoTx must wait at least the configured backoff duration before retrying")
}

func TestDoTx_WithBackoff_ExpBackoff(t *testing.T) {
	d := setupDB(t)
	ctx := context.Background()

	const cap = 50 * time.Millisecond
	var calls atomic.Int32
	var lastAttempt = time.Now()
	delays := make([]time.Duration, 0, 2)

	err := d.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		n := calls.Add(1)
		if n > 1 {
			delays = append(delays, time.Since(lastAttempt))
		}
		lastAttempt = time.Now()

		if n < 3 {
			return testRetryableErr{}
		}
		return w.Create(ctx, newUser("Alice"))
	}, WithRetryLimit(3), WithBackoff(ExpBackoff{
		Base: 1 * time.Millisecond,
		Cap:  cap,
	}))

	require.NoError(t, err)
	require.Len(t, delays, 2, "expected two recorded inter-attempt delays")

	for i, d := range delays {
		// Allow slight scheduling slack above Cap.
		assert.LessOrEqual(t, d, cap+20*time.Millisecond,
			"delay[%d] must not far exceed Cap (%v), got %v", i, cap, d)
	}
}
