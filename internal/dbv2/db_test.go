package dbv2

// §10 — DB construction and lifecycle, §11 — read path, §12 — write path,
// §13 — transactions.
//
// Arrangement uses raw GORM (mustCreateUser / mustCreateRole) and effects are
// asserted with raw GORM (requireUserRow / requireUserRowGone / countUserRows);
// only the act step goes through [Reader] / [Writer]. Seeding through the same
// method a test exercises would make a failure ambiguous.

import (
	"context"
	stderrors "errors"
	"sync"

	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/core"
	testhelper "github.com/agile-crypto/citius-server/internal/dbv2/test"
	"github.com/agile-crypto/citius-server/internal/dbv2/timestamp"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// nowTimestamp stamps a proto timestamp for rows arranged through raw GORM. The
// layer sets these columns itself on the act path; arrangement has to do it by
// hand.
func nowTimestamp() *timestamp.Timestamp {
	return timestamp.New(time.Now().UTC())
}

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

// versionedItem is a model whose version column is *not* named "version", which
// is what makes WithVersionColumn testable (12.2.10, 12.3.5). It is a plain
// struct rather than a proto because the point is the column name, not the
// encoding.
type versionedItem struct {
	PublicId   string `gorm:"primaryKey;not null"`
	Name       string
	RowVersion uint32
	CreateTime time.Time
	UpdateTime time.Time
}

// TableName fixes the table so it does not depend on the struct name.
func (versionedItem) TableName() string { return "versioned_items" }

// setupVersionedItems migrates the versionedItem table and seeds one row through
// raw GORM, returning it.
func setupVersionedItems(t *testing.T, g *gorm.DB, name string, version uint32) *versionedItem {
	t.Helper()

	require.NoError(t, g.AutoMigrate(&versionedItem{}))
	item := &versionedItem{
		PublicId:   core.NewID("itm_"),
		Name:       name,
		RowVersion: version,
		CreateTime: time.Now().UTC(),
		UpdateTime: time.Now().UTC(),
	}
	require.NoError(t, g.Create(item).Error)
	return item
}

// shadowTableName is the alternate table the WithTableName cases target.
const shadowTableName = "users_shadow"

// ShadowUser mirrors the columns of [User] in a second table, so a call carrying
// WithTableName has somewhere to land.
//
// It is a flat struct rather than the User model under a table override: User
// carries relation fields (Role, Metadata) that GORM's migrator cannot reorder
// when the table name is overridden.
type ShadowUser struct {
	PublicId   string `gorm:"primaryKey;not null"`
	Name       string `gorm:"not null"`
	Email      string `gorm:"not null"`
	Version    uint32 `gorm:"not null"`
	CreateTime *timestamp.Timestamp
	UpdateTime *timestamp.Timestamp
	RoleId     string `gorm:"not null"`
	Active     bool   `gorm:"not null"`
}

// TableName puts ShadowUser in the shadow table.
func (ShadowUser) TableName() string { return shadowTableName }

// setupShadowTable creates the shadow table.
func setupShadowTable(t *testing.T, g *gorm.DB) {
	t.Helper()
	require.NoError(t, g.AutoMigrate(&ShadowUser{}))
}

// countRowsIn counts the rows of an arbitrary table, for assertions about a
// shadow table.
func countRowsIn(t *testing.T, g *gorm.DB, table string) int64 {
	t.Helper()

	var n int64
	require.NoError(t, g.Table(table).Count(&n).Error)
	return n
}

// unreachablePostgres returns a dialector pointed at a closed local port: a
// target that dials and is refused, without needing a server.
func unreachablePostgres(t *testing.T) gorm.Dialector {
	t.Helper()
	return postgres.New(postgres.Config{
		DSN: "host=127.0.0.1 port=1 user=nobody password=nobody dbname=nothing sslmode=disable connect_timeout=2",
	})
}

// ---------------------------------------------------------------------------
// §10 — Construction and lifecycle
// ---------------------------------------------------------------------------

// 10.1
func TestNew_Success(t *testing.T) {
	ctx := context.Background()

	db, err := New(ctx, sqlite.Open(t.TempDir()+"/new.db"))
	require.NoError(t, err)
	require.NotNil(t, db)
	t.Cleanup(func() { _ = db.Close() })
}

// 10.2 — the returned handle is live with no additional setup.
func TestNew_PingsBeforeReturning(t *testing.T) {
	ctx := context.Background()

	db, err := New(ctx, sqlite.Open(t.TempDir()+"/ping.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	require.NoError(t, db.Ping(ctx))
}

// 10.3 — an undialable dialector yields CodeUnavailable and a nil *DB, so a
// caller can never hold a dead handle.
func TestNew_UnreachableTarget_Unavailable(t *testing.T) {
	ctx := context.Background()

	db, err := New(ctx, unreachablePostgres(t))

	require.Error(t, err)
	require.Nil(t, db)
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
}

// 10.4 — construction options land on db.opts.
func TestNew_ResolvesOptions(t *testing.T) {
	ctx := context.Background()

	db, err := New(ctx, sqlite.Open(t.TempDir()+"/opts.db"),
		WithMaxOpenConns(4),
		WithMaxIdleConns(3),
		WithConnMaxLifetime(90*time.Second),
		WithSlowQueryThreshold(75*time.Millisecond),
		WithQueryTimeout(6*time.Second),
		WithOplogKeyID("kid-1"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	require.Equal(t, 4, db.opts.withMaxOpenConns)
	require.Equal(t, 3, db.opts.withMaxIdleConns)
	require.Equal(t, 90*time.Second, db.opts.withConnMaxLifetime)
	require.Equal(t, 75*time.Millisecond, db.opts.withSlowQueryThreshold)
	require.Equal(t, 6*time.Second, db.opts.withQueryTimeout)
	require.Equal(t, "kid-1", db.opts.withOplogKeyID)
}

// 10.5 — the pool settings reach sql.DB. Asserting the option struct alone would
// not catch a value that is resolved and then never applied.
func TestNew_AppliesPoolConfiguration(t *testing.T) {
	ctx := context.Background()

	db, err := New(ctx, sqlite.Open(t.TempDir()+"/pool.db"), WithMaxOpenConns(5))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	sqlDB, err := db.underlying.DB()
	require.NoError(t, err)
	require.Equal(t, 5, sqlDB.Stats().MaxOpenConnections)
}

// 10.6 — a nil dialector is rejected, not a panic.
func TestNew_NilDialector_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	require.NotPanics(t, func() {
		db, err := New(ctx, nil)
		require.Error(t, err)
		require.Nil(t, db)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	})
}

// 10.7 — newDB stores the handle and options without opening a connection or
// touching pool configuration.
func TestNewDB_WrapsHandle(t *testing.T) {
	g := openRawGORM(t, "")

	sqlDB, err := g.DB()
	require.NoError(t, err)
	before := sqlDB.Stats().MaxOpenConnections

	opts := getOpts(WithLimit(7), WithMaxOpenConns(99))
	db := newDB(g, DBNameSQLite, opts)

	require.Same(t, g, db.underlying)
	require.Equal(t, DBNameSQLite, db.dbName)
	require.Equal(t, opts, db.opts)
	require.Equal(t, before, sqlDB.Stats().MaxOpenConnections,
		"newDB must not apply pool configuration")
}

// 10.8
func TestDB_Ping_Healthy(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	require.NoError(t, db.Ping(ctx))
}

// 10.9
func TestDB_Close_ReleasesConnections(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	require.NoError(t, db.Close())
	require.Error(t, db.Ping(ctx), "a closed handle must not answer a ping")
}

// 10.10
func TestDB_Close_Idempotent(t *testing.T) {
	db, _ := setupDB(t)

	require.NoError(t, db.Close())
	require.NotPanics(t, func() { _ = db.Close() })
}

// 10.11 — a read after Close is CodeUnavailable, not CodeInternal: that is the
// distinction a caller acts on.
func TestDB_OperationAfterClose_Unavailable(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, db.Close())

	var u User
	err := db.LookupByID(ctx, &u, users[0].PublicId)
	require.Error(t, err)
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
}

// 10.12 — fn is called exactly once with a non-nil handle and the options.
func TestDB_Escape_InvokesFn(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	var gotOpts int
	require.NoError(t, db.Escape(ctx, func(g *gorm.DB, opt ...Option) error {
		calls++
		require.NotNil(t, g)
		gotOpts = len(opt)
		return nil
	}, WithLimit(3), WithOrder("name asc")))

	require.Equal(t, 1, calls)
	require.Equal(t, 2, gotOpts, "the options must reach fn")
}

// 10.13 — a sentinel error from fn is returned and stays matchable.
func TestDB_Escape_PropagatesError(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	sentinel := stderrors.New("escape failed")
	err := db.Escape(ctx, func(*gorm.DB, ...Option) error { return sentinel })

	require.Error(t, err)
	require.True(t, stderrors.Is(err, sentinel))
}

// 10.14 — the escaped handle is the live one, not a fresh session.
func TestDB_Escape_HandleIsUsable(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	var found User
	require.NoError(t, db.Escape(ctx, func(gdb *gorm.DB, _ ...Option) error {
		return gdb.Where("public_id = ?", users[0].PublicId).First(&found).Error
	}))

	require.Equal(t, users[0].Email, found.Email)
}

// 10.15
func TestDB_IsTx_FalseOutsideTransaction(t *testing.T) {
	db, _ := setupDB(t)
	require.False(t, db.IsTx())
}

// ---------------------------------------------------------------------------
// §11.1 — LookupByID
// ---------------------------------------------------------------------------

// 11.1.1
func TestLookupByID_Found(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)
	want := users[0]

	var got User
	require.NoError(t, db.LookupByID(ctx, &got, want.PublicId))

	require.Equal(t, want.PublicId, got.PublicId)
	require.Equal(t, want.Name, got.Name)
	require.Equal(t, want.Email, got.Email)
	require.Equal(t, want.Version, got.Version)
	require.Equal(t, want.RoleId, got.RoleId)
	require.Equal(t, want.Active, got.Active)
}

// 11.1.2
func TestLookupByID_NotFound(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	var got User
	err := db.LookupByID(ctx, &got, core.NewID("usr_"))

	require.Error(t, err)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
}

// 11.1.3 — an empty id is rejected rather than matching an arbitrary row.
func TestLookupByID_EmptyID_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	var got User
	err := db.LookupByID(ctx, &got, "")

	require.Error(t, err)
	require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
}

// 11.1.4
func TestLookupByID_NonPointerDest_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NotPanics(t, func() {
		err := db.LookupByID(ctx, User{}, users[0].PublicId)
		require.Error(t, err)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	})
}

// 11.1.5
func TestLookupByID_WithWhereClause_Match(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)
	want := users[0]

	var got User
	require.NoError(t, db.LookupByID(ctx, &got, want.PublicId,
		WithWhereClause("name = ?", want.Name)))

	require.Equal(t, want.PublicId, got.PublicId)
}

// 11.1.6
func TestLookupByID_WithWhereClause_Excludes(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	var got User
	err := db.LookupByID(ctx, &got, users[0].PublicId,
		WithWhereClause("name = ?", "nobody"))

	require.Error(t, err)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
}

// 11.1.7 — reads from an alternate table with the same shape, ignoring the
// model's own.
func TestLookupByID_WithTableName(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)
	setupShadowTable(t, g)

	shadow := newUser("Shadow", "admin")
	require.NoError(t, g.Create(&ShadowUser{
		PublicId:   shadow.PublicId,
		Name:       shadow.Name,
		Email:      shadow.Email,
		Version:    shadow.Version,
		CreateTime: nowTimestamp(),
		UpdateTime: nowTimestamp(),
		RoleId:     shadow.RoleId,
		Active:     true,
	}).Error)

	var got User
	require.NoError(t, db.LookupByID(ctx, &got, shadow.PublicId, WithTableName(shadowTableName)))
	require.Equal(t, shadow.Email, got.Email)

	// The same id is absent from the model's own table.
	var missing User
	require.Error(t, db.LookupByID(ctx, &missing, shadow.PublicId))
}

// 11.1.9
func TestLookupByID_ContextCancelled(t *testing.T) {
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var got User
	err := db.LookupByID(ctx, &got, users[0].PublicId)

	require.Error(t, err)
	require.True(t, stderrors.Is(err, context.Canceled),
		"cancellation must remain visible, got %v", err)
}

// ---------------------------------------------------------------------------
// §11.3 — FindWhere
// ---------------------------------------------------------------------------

// 11.3.1
func TestFindWhere_ReturnsMatching(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	_, roles := mustCreateSampleUsersWithRoles(t, g)

	var userRole *Role
	for _, r := range roles {
		if r.Name == "user" {
			userRole = r
		}
	}
	require.NotNil(t, userRole)

	var got []*User
	require.NoError(t, db.FindWhere(ctx, &got, "role_id = ?", []any{userRole.PublicId}))

	names := map[string]bool{}
	for _, u := range got {
		names[u.Name] = true
	}
	require.Len(t, got, 2)
	require.Equal(t, map[string]bool{"Bob": true, "Charlie": true}, names)
}

// 11.3.2 — an empty result is a nil error and a zero-length slice, not not-found.
func TestFindWhere_EmptyResultIsNotError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	var got []*User
	require.NoError(t, db.FindWhere(ctx, &got, "name = ?", []any{"Nobody"}))
	require.Empty(t, got)
}

// 11.3.3
func TestFindWhere_NoFilter(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	var got []*User
	require.NoError(t, db.FindWhere(ctx, &got, "1 = 1", nil))
	require.Len(t, got, len(users))
}

// 11.3.4
func TestFindWhere_NonSlicePointerDest_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	require.NotPanics(t, func() {
		var notASlice User
		err := db.FindWhere(ctx, &notASlice, "1 = 1", nil)
		require.Error(t, err)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	})
}

// 11.3.8 — an injection attempt in the args is bound, not interpolated.
func TestFindWhere_ArgsAreParameterized(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	var got []*User
	require.NoError(t, db.FindWhere(ctx, &got, "name = ?", []any{"Alice' OR 1=1 --"}))
	require.Empty(t, got, "the argument must be bound, not interpolated")
}

// 11.3.9 — a pre-populated destination slice is replaced, not appended to.
func TestFindWhere_ResetsDestSlice(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	got := []*User{newUser("Stale", "admin"), newUser("Stale2", "admin")}
	require.NoError(t, db.FindWhere(ctx, &got, "name = ?", []any{"Alice"}))

	require.Len(t, got, 1)
	require.Equal(t, "Alice", got[0].Name)
}

// ---------------------------------------------------------------------------
// §12.1 — Create
// ---------------------------------------------------------------------------
//
// §12.1 asks for each case to run with a single value and with an array of
// values. Create currently supports single-row creation only, so every test
// below uses a single value; the array half is recorded as a limitation in
// testcases_implementation.md.

// 12.1.1 — the row exists afterwards with matching fields, asserted with raw
// GORM.
func TestCreate_InsertsRow(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	want := newUser("Alice", "admin")
	require.NoError(t, db.Create(ctx, want))

	require.Equal(t, int64(1), countUserRows(t, g))
	row := requireUserRow(t, g, want.PublicId)
	require.Equal(t, want.Name, row.Name)
	require.Equal(t, want.Email, row.Email)
	require.Equal(t, want.Version, row.Version)
	require.Equal(t, want.RoleId, row.RoleId)
	require.Equal(t, want.Active, row.Active)
}

// 12.1.2 — a second insert of the same primary key is CodeAlreadyExists.
func TestCreate_DuplicateKey_AlreadyExists(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.Create(ctx, u))

	err := db.Create(ctx, u)
	require.Error(t, err)
	require.True(t, errors.IsAlreadyExists(err), "want already-exists, got %v", err)
	require.Equal(t, int64(1), countUserRows(t, g), "the duplicate insert must add no row")
}

// 12.1.3 — a nil value is rejected without a panic.
func TestCreate_NilValue_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)

	require.NotPanics(t, func() {
		err := db.Create(ctx, nil)
		require.Error(t, err)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	})
	require.Zero(t, countUserRows(t, g))
}

// 12.1.4 — the row lands in the alternate table and the model's own table stays
// empty.
func TestCreate_WithTableName(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)
	setupShadowTable(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.Create(ctx, u, WithTableName(shadowTableName)))

	require.Equal(t, int64(1), countRowsIn(t, g, shadowTableName))
	require.Zero(t, countUserRows(t, g), "the model's own table must stay empty")
}

// 12.1.5 — a User with an empty name is rejected by the model's own validator and
// no row is inserted.
//
// The assertion is on the error, not on a code: the layer does not reassign the
// validator's meaning, so the code that arrives is whatever VetForWrite chose.
func TestCreate_VetForWrite_Rejects(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	invalid := newUser("Alice", "admin")
	invalid.Name = ""

	err := db.Create(ctx, invalid)
	require.Error(t, err)
	require.ErrorContains(t, err, "Name must not be empty",
		"the model's own validation error must reach the caller")
	require.Zero(t, countUserRows(t, g), "a rejected write must insert no row")
}

// 12.1.7 — a Role, which implements no validator, inserts normally.
func TestCreate_ModelWithoutValidator_Succeeds(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)

	r := newRole("auditor")
	require.NoError(t, db.Create(ctx, r))

	var count int64
	require.NoError(t, g.Model(&Role{}).Where("public_id = ?", r.PublicId).Count(&count).Error)
	require.Equal(t, int64(1), count)
}

// 12.1.11 — rows affected is 1 on success.
func TestCreate_WithReturnRowsAffected(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	var rows int64
	require.NoError(t, db.Create(ctx, newUser("Alice", "admin"), WithReturnRowsAffected(&rows)))

	require.Equal(t, int64(1), rows)
	require.Equal(t, int64(1), countUserRows(t, g))
}

// 12.1.15 — every row carries create_time and update_time, equal to each other,
// and the timestamps follow creation order across successive Create calls.
func TestCreate_SetsCreateAndUpdateTimeConsistently(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	names := []string{"Alice", "Bob", "Charlie", "Dave"}
	created := make([]*User, 0, len(names))
	for _, n := range names {
		u := newUser(n, "admin")
		require.NoError(t, db.Create(ctx, u))
		created = append(created, u)
		// Successive calls outside a transaction must be strictly ordered in time;
		// the clock resolution makes a short pause necessary for that to be
		// observable.
		time.Sleep(2 * time.Millisecond)
	}

	var prev time.Time
	for i, u := range created {
		row := requireUserRow(t, g, u.PublicId)

		require.NotNil(t, row.CreateTime, "%s: create_time must be set", u.Name)
		require.NotNil(t, row.UpdateTime, "%s: update_time must be set", u.Name)

		ct, ut := row.CreateTime.AsTime(), row.UpdateTime.AsTime()
		require.Equal(t, ct, ut, "%s: create_time and update_time must be equal", u.Name)

		if i > 0 {
			require.True(t, ct.After(prev),
				"%s: create_time %v must follow the previous row's %v", u.Name, ct, prev)
		}
		prev = ct
	}
}

// ---------------------------------------------------------------------------
// §12.2 — Update
// ---------------------------------------------------------------------------

// requireItemRow reads a versionedItem with raw GORM.
func requireItemRow(t *testing.T, g *gorm.DB, id string) *versionedItem {
	t.Helper()

	var item versionedItem
	require.NoError(t, g.Where("public_id = ?", id).First(&item).Error)
	return &item
}

// itemNameIsNull reports, through raw SQL, whether the row's name column is NULL.
// A Go zero value cannot distinguish "" from NULL, so the question has to be put
// to the database.
func itemNameIsNull(t *testing.T, g *gorm.DB, id string) bool {
	t.Helper()

	var isNull bool
	require.NoError(t, g.Raw(
		"SELECT name IS NULL FROM versioned_items WHERE public_id = ?", id).
		Scan(&isNull).Error)
	return isNull
}

// 12.2.1 — the changed field is persisted, including fields whose new value is
// the zero value.
func TestUpdate_ModifiesRow(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	u.Email = "renamed@example.com"
	u.Active = false // the zero value: GORM omits it by default, the layer must not

	require.NoError(t, db.Update(ctx, u))

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "renamed@example.com", row.Email)
	require.False(t, row.Active, "a zero-valued field must be written, not skipped")
}

// 12.2.2
func TestUpdate_UnknownKey_NotFound(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	ghost := newUser("Ghost", "admin")
	err := db.Update(ctx, ghost)

	require.Error(t, err)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
}

// 12.2.3 — only the masked column changes; a second modified field is left
// untouched.
func TestUpdate_WithFieldMasks_RestrictsColumns(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	before := requireUserRow(t, g, u.PublicId)

	u.Email = "masked@example.com"
	u.Name = "NotWritten"

	require.NoError(t, db.Update(ctx, u, WithFieldMasks("email")))

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "masked@example.com", row.Email)
	require.Equal(t, before.Name, row.Name, "an unmasked column must not change")
}

// 12.2.4 — a masked column set to ""/0/false is written. This is the whole point
// of the field mask, and the case GORM gets wrong by default.
func TestUpdate_WithFieldMasks_WritesZeroValues(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	u.Email = ""
	u.Active = false
	u.Version = 0

	require.NoError(t, db.Update(ctx, u, WithFieldMasks("email", "active", "version")))

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "", row.Email)
	require.False(t, row.Active)
	require.Equal(t, uint32(0), row.Version)
}

// 12.2.5 — the named column becomes NULL.
func TestUpdate_WithNullPaths_SetsNull(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	item := setupVersionedItems(t, g, "before", 1)

	require.NoError(t, db.Update(ctx, item, WithNullPaths("name")))

	require.True(t, itemNameIsNull(t, g, item.PublicId), "the named column must be NULL")
}

// 12.2.6 — disjoint field masks and null paths both apply in one statement.
func TestUpdate_WithFieldMasksAndNullPaths_Disjoint(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	item := setupVersionedItems(t, g, "before", 1)

	item.RowVersion = 42
	require.NoError(t, db.Update(ctx, item,
		WithFieldMasks("row_version"),
		WithNullPaths("name")))

	row := requireItemRow(t, g, item.PublicId)
	require.Equal(t, uint32(42), row.RowVersion, "the masked column must be written")
	require.True(t, itemNameIsNull(t, g, item.PublicId), "the null path must be applied")
}

// 12.2.7 — a matching current version updates the row and increments the version
// column.
func TestUpdate_WithVersion_Matching(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	observed := u.Version
	u.Email = "cas@example.com"

	require.NoError(t, db.Update(ctx, u, WithFieldMasks("email"), WithVersion(&observed)))

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "cas@example.com", row.Email)
	require.Equal(t, observed+1, row.Version, "a successful CAS must increment the version")
}

// 12.2.8 — a stale version yields IsStaleVersion, *not* IsNotFound, and leaves
// the row untouched. The most important write-path assertion in the suite.
func TestUpdate_WithVersion_Stale_StaleVersion(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	before := requireUserRow(t, g, u.PublicId)

	stale := u.Version + 7
	u.Email = "lost@example.com"

	err := db.Update(ctx, u, WithFieldMasks("email"), WithVersion(&stale))

	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.False(t, errors.IsNotFound(err), "stale version must never collapse into not-found")

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, before.Email, row.Email, "the row must be untouched")
	require.Equal(t, before.Version, row.Version)
}

// 12.2.9 — a version guard against a non-existent key also yields stale version:
// the code is determined by whether WithVersion was supplied, not by why the
// statement affected zero rows.
func TestUpdate_WithVersion_MissingRow_StaleVersion(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	ghost := newUser("Ghost", "admin")
	observed := ghost.Version

	err := db.Update(ctx, ghost, WithFieldMasks("email"), WithVersion(&observed))

	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.False(t, errors.IsNotFound(err))
}

// 12.2.10 — the guard applies to the named column instead of "version".
func TestUpdate_WithVersionColumn_Custom(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	item := setupVersionedItems(t, g, "before", 3)

	t.Run("matching", func(t *testing.T) {
		observed := uint32(3)
		item.Name = "after"

		require.NoError(t, db.Update(ctx, item,
			WithFieldMasks("name"),
			WithVersion(&observed),
			WithVersionColumn("row_version")))

		row := requireItemRow(t, g, item.PublicId)
		require.Equal(t, "after", row.Name)
		require.Equal(t, uint32(4), row.RowVersion)
	})

	t.Run("stale", func(t *testing.T) {
		stale := uint32(3) // the row now holds 4
		item.Name = "never"

		err := db.Update(ctx, item,
			WithFieldMasks("name"),
			WithVersion(&stale),
			WithVersionColumn("row_version"))

		require.Error(t, err)
		require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
		require.Equal(t, "after", requireItemRow(t, g, item.PublicId).Name)
	})
}

// 12.2.11 — 1 on success, 0 on a stale guard. The count is published even on the
// stale path, which is what makes the distinction observable.
func TestUpdate_WithVersion_RowsAffected(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	observed := u.Version
	u.Email = "counted@example.com"

	var rows int64
	require.NoError(t, db.Update(ctx, u,
		WithFieldMasks("email"), WithVersion(&observed), WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(1), rows)

	stale := observed // the row now holds observed+1
	rows = -1
	err := db.Update(ctx, u,
		WithFieldMasks("email"), WithVersion(&stale), WithReturnRowsAffected(&rows))

	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.Equal(t, int64(0), rows)
}

// 12.2.12 — an arbitrary guard predicate that fails leaves the row unchanged.
func TestUpdate_WithWhereClause_Guard(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	before := requireUserRow(t, g, u.PublicId)
	u.Email = "guarded@example.com"

	err := db.Update(ctx, u,
		WithFieldMasks("email"),
		WithWhereClause("active = ?", false)) // the row is active

	require.Error(t, err)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
	require.Equal(t, before.Email, requireUserRow(t, g, u.PublicId).Email)

	// The same guard, satisfied, does apply the write.
	require.NoError(t, db.Update(ctx, u,
		WithFieldMasks("email"),
		WithWhereClause("active = ?", true)))
	require.Equal(t, "guarded@example.com", requireUserRow(t, g, u.PublicId).Email)
}

// 12.2.14 — two goroutines read the same version and update concurrently:
// exactly one succeeds, the other gets IsStaleVersion. Run with -race.
func TestUpdate_ConcurrentVersionGuard_OneWinner(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target := users[0]
	observed := target.Version

	// A closed channel is the broadcast start signal: both goroutines resume at
	// once, with no missed-send hazard.
	start := make(chan struct{})
	errs := make([]error, 2)

	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			// Each goroutine writes its own model and its own copy of the observed
			// version, so the race under test is in the database, not in Go
			// memory. The clone must be deep: wrapping the same embedded proto
			// pointer would leave GORM's field setters writing shared fields.
			u := &User{User: proto.Clone(target.User).(*testhelper.User)}
			guard := observed

			<-start
			errs[i] = db.Update(ctx, u,
				WithFieldMasks("email"),
				WithVersion(&guard),
				WithWhereClause("public_id = ?", target.PublicId))
		}(i)
	}
	close(start)
	wg.Wait()

	winners, stale := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			winners++
		case errors.IsStaleVersion(err):
			stale++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}

	require.Equal(t, 1, winners, "exactly one writer must win the compare-and-swap")
	require.Equal(t, 1, stale, "the loser must be told its version was stale")
	require.Equal(t, observed+1, requireUserRow(t, g, target.PublicId).Version,
		"the version must advance exactly once")
}

// 12.2.15 — supplying an array of values to Update is CodeInvalidArgument.
func TestUpdate_ArrayOfValues_Fails(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	for _, u := range users {
		u.Email = u.Email + ".modified"
	}

	require.NotPanics(t, func() {
		err := db.Update(ctx, users)
		require.Error(t, err)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	})

	require.NotContains(t, requireUserRow(t, g, users[0].PublicId).Email, ".modified",
		"a rejected bulk update must change nothing")
}

// ---------------------------------------------------------------------------
// §12.3 — Delete / DeleteWhere
// ---------------------------------------------------------------------------

// 12.3.1
func TestDelete_RemovesRow(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target := users[0]
	require.NoError(t, db.Delete(ctx, target))

	requireUserRowGone(t, g, target.PublicId)
	require.Equal(t, int64(len(users)-1), countUserRows(t, g), "no other row may be removed")
}

// 12.3.2
func TestDelete_UnknownKey_NotFound(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	err := db.Delete(ctx, newUser("Ghost", "admin"))

	require.Error(t, err)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// 12.3.3 — a stale guard yields stale-version and the row survives.
func TestDelete_WithVersion_Stale_StaleVersion(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target := users[0]
	stale := target.Version + 7

	err := db.Delete(ctx, target, WithVersion(&stale))

	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.False(t, errors.IsNotFound(err))
	requireUserRow(t, g, target.PublicId)
}

// 12.3.4 — the Update symmetry of 12.2.9: a version guard against a non-existent
// key also yields stale-version, not not-found.
func TestDelete_WithVersion_MissingRow_StaleVersion(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	ghost := newUser("Ghost", "admin")
	observed := ghost.Version

	err := db.Delete(ctx, ghost, WithVersion(&observed))

	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.False(t, errors.IsNotFound(err))
}

// 12.3.5 — the guard applies to the named column instead of "version".
func TestDelete_WithVersionColumn_Custom(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	item := setupVersionedItems(t, g, "target", 3)

	stale := uint32(2)
	err := db.Delete(ctx, item, WithVersion(&stale), WithVersionColumn("row_version"))
	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.NotNil(t, requireItemRow(t, g, item.PublicId), "the row must survive a stale guard")

	matching := uint32(3)
	require.NoError(t, db.Delete(ctx, item, WithVersion(&matching), WithVersionColumn("row_version")))

	var count int64
	require.NoError(t, g.Model(&versionedItem{}).Where("public_id = ?", item.PublicId).Count(&count).Error)
	require.Zero(t, count)
}

// 12.3.6 — 1 on success, 0 on a stale guard.
func TestDelete_WithVersion_RowsAffected(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target := users[0]

	var rows int64 = -1
	stale := target.Version + 7
	err := db.Delete(ctx, target, WithVersion(&stale), WithReturnRowsAffected(&rows))
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
	require.Equal(t, int64(0), rows)

	matching := target.Version
	require.NoError(t, db.Delete(ctx, target, WithVersion(&matching), WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(1), rows)
	requireUserRowGone(t, g, target.PublicId)
}

// 12.3.8 — matching rows go, non-matching rows stay.
func TestDeleteWhere_RemovesMatching(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, roles := mustCreateSampleUsersWithRoles(t, g)

	var userRole *Role
	for _, r := range roles {
		if r.Name == "user" {
			userRole = r
		}
	}
	require.NotNil(t, userRole)

	require.NoError(t, db.DeleteWhere(ctx, &User{}, "role_id = ?", []any{userRole.PublicId}))

	require.Equal(t, int64(len(users)-2), countUserRows(t, g))
	for _, u := range users {
		if u.RoleId == userRole.PublicId {
			requireUserRowGone(t, g, u.PublicId)
		} else {
			requireUserRow(t, g, u.PublicId)
		}
	}

	// A bulk delete on one table must leave another alone.
	var roleCount int64
	require.NoError(t, g.Model(&Role{}).Count(&roleCount).Error)
	require.Equal(t, int64(len(roles)), roleCount)
}

// 12.3.9
func TestDeleteWhere_NoMatchIsNotError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, db.DeleteWhere(ctx, &User{}, "name = ?", []any{"Nobody"}))
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// 12.3.10
func TestDeleteWhere_ReportsRowsAffected(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	var rows int64
	require.NoError(t, db.DeleteWhere(ctx, &User{}, "name IN (?)",
		[]any{[]string{"Bob", "Charlie"}}, WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(2), rows)

	rows = -1
	require.NoError(t, db.DeleteWhere(ctx, &User{}, "name = ?", []any{"Nobody"},
		WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(0), rows)
}

// 12.3.12 — an injection attempt in the args deletes nothing.
func TestDeleteWhere_ArgsAreParameterized(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, db.DeleteWhere(ctx, &User{}, "name = ?", []any{"Alice' OR '1'='1"}))

	require.Equal(t, int64(len(users)), countUserRows(t, g),
		"the argument must be bound, not interpolated")
}

// 12.3.13 — an empty predicate is rejected rather than silently truncating the
// table.
func TestDeleteWhere_EmptyWhere_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	for _, where := range []string{"", "   "} {
		err := db.DeleteWhere(ctx, &User{}, where, nil)
		require.Error(t, err)
		require.True(t, errors.IsInvalidArgument(err), "want invalid argument for %q, got %v", where, err)
	}
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// ---------------------------------------------------------------------------
// §12.5 — Exec
// ---------------------------------------------------------------------------

// insertUserSQL is the raw statement the Exec tests issue, spelled out here so
// each test reads as one act.
const insertUserSQL = `INSERT INTO users (public_id, name, email, version, role_id, active)
	VALUES (?, ?, ?, ?, ?, ?)`

// 12.5.1
func TestExec_ExecutesStatement(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	roles := mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.Exec(ctx, insertUserSQL,
		[]any{u.PublicId, u.Name, u.Email, u.Version, roles[0].PublicId, true}))

	require.Equal(t, u.Email, requireUserRow(t, g, u.PublicId).Email)
}

// 12.5.2
func TestExec_Update(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target, other := users[0], users[1]
	require.NoError(t, db.Exec(ctx, "UPDATE users SET email = ? WHERE public_id = ?",
		[]any{"raw@example.com", target.PublicId}))

	require.Equal(t, "raw@example.com", requireUserRow(t, g, target.PublicId).Email)
	require.Equal(t, other.Email, requireUserRow(t, g, other.PublicId).Email,
		"no other row may be modified")
}

// 12.5.3
func TestExec_Delete(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	target := users[0]
	require.NoError(t, db.Exec(ctx, "DELETE FROM users WHERE public_id = ?", []any{target.PublicId}))

	requireUserRowGone(t, g, target.PublicId)
	require.Equal(t, int64(len(users)-1), countUserRows(t, g))
}

// 12.5.4 — the count is reported for each of INSERT, UPDATE and DELETE.
func TestExec_WithReturnRowsAffected(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, roles := mustCreateSampleUsersWithRoles(t, g)

	var rows int64

	u := newUser("Eve", "admin")
	require.NoError(t, db.Exec(ctx, insertUserSQL,
		[]any{u.PublicId, u.Name, u.Email, u.Version, roles[0].PublicId, true},
		WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(1), rows, "INSERT")

	require.NoError(t, db.Exec(ctx, "UPDATE users SET active = ? WHERE 1 = 1",
		[]any{false}, WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(len(users)+1), rows, "UPDATE")

	require.NoError(t, db.Exec(ctx, "DELETE FROM users WHERE public_id = ?",
		[]any{u.PublicId}, WithReturnRowsAffected(&rows)))
	require.Equal(t, int64(1), rows, "DELETE")
}

// 12.5.5 — an injection attempt in the args is bound, not interpolated.
func TestExec_ArgsAreParameterized(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	var rows int64
	require.NoError(t, db.Exec(ctx, "DELETE FROM users WHERE name = ?",
		[]any{"Alice' OR '1'='1"}, WithReturnRowsAffected(&rows)))

	require.Equal(t, int64(0), rows)
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// 12.5.6 — malformed SQL surfaces as an error, not a panic.
func TestExec_InvalidSQL_Error(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NotPanics(t, func() {
		require.Error(t, db.Exec(ctx, "DELET FROM users", nil))
		require.Error(t, db.Exec(ctx, "", nil), "an empty statement is rejected")
	})
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// 12.5.8
func TestExec_ContextCancelled(t *testing.T) {
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := db.Exec(ctx, "DELETE FROM users WHERE name = ?", []any{"Alice"})

	require.Error(t, err)
	require.True(t, stderrors.Is(err, context.Canceled),
		"cancellation must remain visible, got %v", err)
	require.Equal(t, int64(len(users)), countUserRows(t, g))
}

// ---------------------------------------------------------------------------
// §13 — Transactions
// ---------------------------------------------------------------------------

// retryableErr builds an error the default classifier retries, so a handler can
// simulate a lost race without provoking a real one.
func retryableErr() error {
	return errors.New(context.Background(), "dbv2.test", errors.CodeSerializationFailure,
		"simulated serialization failure")
}

// 13.1
func TestDoTx_Commit(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		return w.Create(ctx, u)
	}))

	require.Equal(t, u.Email, requireUserRow(t, g, u.PublicId).Email)
}

// 13.2
func TestDoTx_RollbackOnHandlerError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	sentinel := stderrors.New("handler failed")
	u := newUser("Alice", "admin")

	err := db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		return sentinel
	})

	require.Error(t, err)
	require.True(t, stderrors.Is(err, sentinel))
	requireUserRowGone(t, g, u.PublicId)
}

// 13.3
func TestDoTx_MultipleWritesAtomic(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)

	role := newRole("auditor")
	u := newUser("Alice", "admin", role)

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		if err := w.Create(ctx, role); err != nil {
			return err
		}
		return w.Create(ctx, u)
	}))

	requireUserRow(t, g, u.PublicId)

	var roleCount int64
	require.NoError(t, g.Model(&Role{}).Where("public_id = ?", role.PublicId).Count(&roleCount).Error)
	require.Equal(t, int64(1), roleCount)
}

// 13.4
func TestDoTx_MultipleWritesRollbackTogether(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)

	role := newRole("auditor")
	u := newUser("Alice", "admin", role)

	err := db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		if err := w.Create(ctx, role); err != nil {
			return err
		}
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		return stderrors.New("abort")
	})
	require.Error(t, err)

	requireUserRowGone(t, g, u.PublicId)
	var roleCount int64
	require.NoError(t, g.Model(&Role{}).Where("public_id = ?", role.PublicId).Count(&roleCount).Error)
	require.Zero(t, roleCount, "neither write may survive")
}

// 13.5 — a read inside the handler sees a row written earlier in the same
// transaction.
func TestDoTx_HandlerSeesOwnWrites(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, r Reader, w Writer) error {
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		var found User
		if err := r.LookupByID(ctx, &found, u.PublicId); err != nil {
			return err
		}
		require.Equal(t, u.Email, found.Email)
		return nil
	}))

	requireUserRow(t, g, u.PublicId)
}

// 13.7 — a panic in the handler rolls back and does not leak an open
// transaction; the panic propagates.
func TestDoTx_HandlePanics_RollsBack(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")

	require.Panics(t, func() {
		_ = db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
			if err := w.Create(ctx, u); err != nil {
				return err
			}
			panic("handler exploded")
		})
	})

	requireUserRowGone(t, g, u.PublicId)

	// The transaction must not be left open: a subsequent write on the same handle
	// succeeds rather than blocking or failing.
	require.NoError(t, db.Create(ctx, newUser("Bob", "admin")))
}

// 13.8 — a handler failing once with a retryable error then succeeding is called
// exactly twice and returns nil.
func TestDoTx_RetriesRetryableError(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	calls := 0
	u := newUser("Alice", "admin")

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
		calls++
		if calls == 1 {
			return retryableErr()
		}
		return w.Create(ctx, u)
	}, WithBackoff(ConstBackoff{})))

	require.Equal(t, 2, calls)
	requireUserRow(t, g, u.PublicId)
}

// 13.9
func TestDoTx_DoesNotRetryTerminalError(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Reader, Writer) error {
		calls++
		return errors.New(ctx, "dbv2.test", errors.CodeInvalidArgument, "terminal")
	}, WithBackoff(ConstBackoff{}))

	require.Error(t, err)
	require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
	require.Equal(t, 1, calls)
}

// 13.10 — with WithRetryLimit(2) and an always-retryable error the handler runs
// three times and the result is CodeUnavailable with the cause reachable.
func TestDoTx_ExhaustsRetryLimit(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	cause := retryableErr()

	err := db.DoTx(ctx, func(context.Context, Reader, Writer) error {
		calls++
		return cause
	}, WithRetryLimit(2), WithBackoff(ConstBackoff{}))

	require.Error(t, err)
	require.Equal(t, 3, calls, "one initial attempt plus two retries")
	require.True(t, errors.IsUnavailable(err), "want unavailable, got %v", err)
	require.True(t, stderrors.Is(err, cause), "the cause must stay reachable")
}

// 13.11
func TestDoTx_RetryLimitZero(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Reader, Writer) error {
		calls++
		return retryableErr()
	}, WithRetryLimit(0), WithBackoff(ConstBackoff{}))

	require.Error(t, err)
	require.Equal(t, 1, calls, "WithRetryLimit(0) must mean no retries")
}

// 13.12 — the recorded attempt numbers are 0, 1, 2: one call per retry,
// zero-indexed.
func TestDoTx_UsesBackoffBetweenAttempts(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	backoff := &stubBackoff{}
	err := db.DoTx(ctx, func(context.Context, Reader, Writer) error {
		return retryableErr()
	}, WithRetryLimit(3), WithBackoff(backoff))

	require.Error(t, err)
	require.Equal(t, []int{0, 1, 2}, backoff.Attempts)
}

// 13.13 — cancelling after the first attempt stops the loop and surfaces
// cancellation; the handler is not called again.
func TestDoTx_ContextCancelledDuringRetry(t *testing.T) {
	db, _ := setupDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	calls := 0
	err := db.DoTx(ctx, func(context.Context, Reader, Writer) error {
		calls++
		cancel() // cancel while the first attempt is still running
		return retryableErr()
	}, WithRetryLimit(5), WithBackoff(ConstBackoff{Wait: 10 * time.Millisecond}))

	require.Error(t, err)
	require.Equal(t, 1, calls, "the handler must not be called again after cancellation")
	require.True(t, stderrors.Is(err, context.Canceled),
		"cancellation must remain visible, got %v", err)
}

// 13.14 — a caller classifier makes a normally-terminal error retryable.
func TestDoTx_WithRetryable_CustomClassifier(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)

	calls := 0
	err := db.DoTx(ctx, func(ctx context.Context, _ Reader, _ Writer) error {
		calls++
		if calls < 3 {
			return errors.New(ctx, "dbv2.test", errors.CodeNotFound, "normally terminal")
		}
		return nil
	},
		WithRetryable(errors.IsNotFound),
		WithRetryLimit(5),
		WithBackoff(ConstBackoff{}))

	require.NoError(t, err)
	require.Equal(t, 3, calls)
}

// 13.15 — a row written during a failed attempt is not visible to the next one:
// each retry starts from a clean transaction.
func TestDoTx_RollsBackBetweenRetries(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	attempts := 0

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, r Reader, w Writer) error {
		attempts++

		var seen []*User
		if err := r.FindWhere(ctx, &seen, "public_id = ?", []any{u.PublicId}); err != nil {
			return err
		}
		require.Empty(t, seen, "attempt %d must not see the previous attempt's write", attempts)

		// A fresh model each time: the first attempt's Create stamps the one it was
		// given, and reusing it would confuse a rollback with a no-op.
		attempt := newUser("Alice", "admin")
		attempt.PublicId = u.PublicId
		if err := w.Create(ctx, attempt); err != nil {
			return err
		}

		if attempts == 1 {
			return retryableErr()
		}
		return nil
	}, WithBackoff(ConstBackoff{})))

	require.Equal(t, 2, attempts)
	requireUserRow(t, g, u.PublicId)
}

// 12.1.17 — a Create carrying a write hook, outside any caller transaction, runs
// in a transaction the layer opens itself, so the created row and a row the hook
// writes share one timestamp.
//
// The regression this guards is subtle: the statement can only take the
// transaction's timestamp from the handle that executes it. Reading it from the
// enclosing handle instead yields the statement clock, and the two rows drift
// apart by microseconds — enough to violate Dev notes §1, and small enough that
// only an equality assertion catches it.
func TestCreate_WithHook_SharesTransactionTimestamp(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	sideEffect := newRole("side-effect")

	require.NoError(t, db.Create(ctx, u,
		WithAfterWrite(func(ctx context.Context, _ Reader, w Writer, _ any) error {
			return w.Create(ctx, sideEffect)
		})))

	row := requireUserRow(t, g, u.PublicId)

	var gotRole Role
	require.NoError(t, g.Where("public_id = ?", sideEffect.PublicId).First(&gotRole).Error)

	require.Equal(t, row.CreateTime.AsTime(), gotRole.CreateTime.AsTime(),
		"the row and the hook's row must share the transaction timestamp")
	require.Equal(t, row.CreateTime.AsTime(), row.UpdateTime.AsTime(),
		"a created row's create_time and update_time must be equal")
}

// 12.2.16 — the Update counterpart of 12.1.17: update_time comes from the
// transaction the layer opened, not from the statement clock.
func TestUpdate_WithHook_SharesTransactionTimestamp(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	u.Email = "hooked@example.com"
	sideEffect := newRole("side-effect-update")

	require.NoError(t, db.Update(ctx, u, WithFieldMasks("email"),
		WithAfterWrite(func(ctx context.Context, _ Reader, w Writer, _ any) error {
			return w.Create(ctx, sideEffect)
		})))

	row := requireUserRow(t, g, u.PublicId)
	require.Equal(t, "hooked@example.com", row.Email)

	var gotRole Role
	require.NoError(t, g.Where("public_id = ?", sideEffect.PublicId).First(&gotRole).Error)

	require.Equal(t, row.UpdateTime.AsTime(), gotRole.CreateTime.AsTime(),
		"the updated row and the hook's row must share the transaction timestamp")
}

// 12.1.12 — a duplicate insert absorbed by ON CONFLICT DO NOTHING succeeds,
// reports 0 rows affected, and leaves the original row unchanged.
//
// Both conflict targets a repository realistically uses are covered: the primary
// key, and a composite unique index — the natural-business-key case the option
// exists for.
func TestCreate_WithOnConflict_DoNothing(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name string
		// target is the conflict target under test.
		target []string
		// duplicate builds a row that collides with u on that target.
		duplicate func(u *User) *User
	}{
		{
			name:   "primary key target",
			target: []string{"public_id"},
			duplicate: func(u *User) *User {
				dup := newUser("Bob", "admin")
				dup.PublicId = u.PublicId
				return dup
			},
		},
		{
			name:   "composite unique index target",
			target: []string{"name", "version"},
			duplicate: func(u *User) *User {
				// A different primary key, colliding on the (name, version) index.
				dup := newUser(u.Name, "admin")
				dup.Version = u.Version
				dup.Email = "other@example.com"
				return dup
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db, g := setupDB(t)
			mustCreateDefaultRoles(t, g)

			u := newUser("Alice", "admin")
			require.NoError(t, db.Create(ctx, u))
			before := requireUserRow(t, g, u.PublicId)

			var rows int64
			require.NoError(t, db.Create(ctx, tc.duplicate(u),
				WithOnConflict(OnConflict{Columns: tc.target, Action: ConflictDoNothing}),
				WithReturnRowsAffected(&rows)))

			require.Equal(t, int64(0), rows,
				"an absorbed conflict is a success with zero rows affected")
			require.Equal(t, int64(1), countUserRows(t, g), "no row may be inserted")

			after := requireUserRow(t, g, u.PublicId)
			require.Equal(t, before.Email, after.Email, "the original row must be unchanged")
			require.Equal(t, before.Name, after.Name)
			require.Equal(t, before.Version, after.Version)
		})
	}
}

// 12.1.13 — a duplicate insert with ON CONFLICT DO UPDATE writes the named
// columns and no others.
func TestCreate_WithOnConflict_DoUpdate(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		target    []string
		duplicate func(u *User) *User
	}{
		{
			name:   "primary key target",
			target: []string{"public_id"},
			duplicate: func(u *User) *User {
				dup := newUser(u.Name, "admin")
				dup.PublicId = u.PublicId
				dup.Version = u.Version
				return dup
			},
		},
		{
			name:   "composite unique index target",
			target: []string{"name", "version"},
			duplicate: func(u *User) *User {
				dup := newUser(u.Name, "admin")
				dup.Version = u.Version
				return dup
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db, g := setupDB(t)
			mustCreateDefaultRoles(t, g)

			u := newUser("Alice", "admin")
			require.NoError(t, db.Create(ctx, u))
			before := requireUserRow(t, g, u.PublicId)

			dup := tc.duplicate(u)
			dup.Email = "updated@example.com"
			dup.Active = false // not named in UpdateColumns: must not be written

			require.NoError(t, db.Create(ctx, dup,
				WithOnConflict(OnConflict{
					Columns:       tc.target,
					Action:        ConflictDoUpdate,
					UpdateColumns: []string{"email"},
				})))

			require.Equal(t, int64(1), countUserRows(t, g), "the conflict must update, not insert")

			after := requireUserRow(t, g, u.PublicId)
			require.Equal(t, "updated@example.com", after.Email, "the named column is written")
			require.Equal(t, before.Active, after.Active, "an unnamed column must not change")
			require.Equal(t, before.Name, after.Name)
			require.Equal(t, before.Version, after.Version)
		})
	}
}

// ---------------------------------------------------------------------------
// §12.4 — Hooks: transaction contract (phase 2)
// ---------------------------------------------------------------------------

// retryableHook returns a before-write hook that fails with a retryable error on
// its first failWhile invocations and succeeds afterwards, counting every call.
//
// A retryable code is what makes the retry loop visible: the layer's default
// classifier retries CodeSerializationFailure, so whether the hook runs again is
// decided by the hook retry policy alone.
func retryableHook(calls *int, failWhile int) BeforeWriteFn {
	return func(ctx context.Context, _ Reader, _ Writer, _ any) error {
		*calls++
		if *calls <= failWhile {
			return errors.New(ctx, "dbv2.test", errors.CodeSerializationFailure,
				"simulated serialization failure in hook")
		}
		return nil
	}
}

// 12.4.9 — without WithHooksRetries a hook is invoked exactly once. The layer
// opens the hooks' transaction for atomicity; it does not thereby adopt a retry
// policy the caller never asked for.
func TestHooks_NotRetriedByDefault(t *testing.T) {
	ctx := context.Background()

	t.Run("before-write hook", func(t *testing.T) {
		db, g := setupDB(t)
		mustCreateDefaultRoles(t, g)

		calls := 0
		u := newUser("Alice", "admin")

		err := db.Create(ctx, u, WithBeforeWrite(retryableHook(&calls, 100)))

		require.Error(t, err)
		require.True(t, errors.IsSerializationFailure(err), "want the hook's own error, got %v", err)
		require.Equal(t, 1, calls, "the hook must run exactly once by default")
		requireUserRowGone(t, g, u.PublicId)
	})

	t.Run("after-write hook", func(t *testing.T) {
		db, g := setupDB(t)
		mustCreateDefaultRoles(t, g)

		calls := 0
		u := newUser("Alice", "admin")

		err := db.Create(ctx, u, WithAfterWrite(func(ctx context.Context, _ Reader, _ Writer, _ any) error {
			calls++
			return errors.New(ctx, "dbv2.test", errors.CodeSerializationFailure, "simulated")
		}))

		require.Error(t, err)
		require.Equal(t, 1, calls, "the hook must run exactly once by default")
		requireUserRowGone(t, g, u.PublicId)
	})
}

// 12.4.10 — with WithHooksRetries the hooks' transaction is retried: a hook that
// fails once and then succeeds lets the write commit, and an always-failing hook
// runs exactly limit+1 times.
func TestHooks_RetriedWithHooksRetries(t *testing.T) {
	ctx := context.Background()

	t.Run("recovers on the second attempt", func(t *testing.T) {
		db, g := setupDB(t)
		mustCreateDefaultRoles(t, g)

		calls := 0
		u := newUser("Alice", "admin")

		require.NoError(t, db.Create(ctx, u,
			WithBeforeWrite(retryableHook(&calls, 1)),
			WithHooksRetries(ConstBackoff{}, 3)))

		require.Equal(t, 2, calls, "one failed attempt, then success")
		requireUserRow(t, g, u.PublicId)
	})

	t.Run("exhausts the limit", func(t *testing.T) {
		db, g := setupDB(t)
		mustCreateDefaultRoles(t, g)

		calls := 0
		u := newUser("Alice", "admin")

		err := db.Create(ctx, u,
			WithBeforeWrite(retryableHook(&calls, 100)),
			WithHooksRetries(ConstBackoff{}, 2))

		require.Error(t, err)
		require.Equal(t, 3, calls, "one initial attempt plus two retries")
		requireUserRowGone(t, g, u.PublicId)
	})

	t.Run("after-write hook is retried too", func(t *testing.T) {
		db, g := setupDB(t)
		mustCreateDefaultRoles(t, g)

		calls := 0
		u := newUser("Alice", "admin")

		require.NoError(t, db.Create(ctx, u,
			WithAfterWrite(func(ctx context.Context, _ Reader, _ Writer, _ any) error {
				calls++
				if calls <= 1 {
					return errors.New(ctx, "dbv2.test", errors.CodeSerializationFailure, "simulated")
				}
				return nil
			}),
			WithHooksRetries(ConstBackoff{}, 3)))

		require.Equal(t, 2, calls)
		requireUserRow(t, g, u.PublicId)
	})
}

// 12.4.11 — a hook on a transaction-scoped handle is rejected: the hooks' retry
// policy and the enclosing transaction's cannot both be honoured (§5).
func TestHooks_InsideTransaction_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	// arrange seeds whatever the write needs and returns the act. Seeding happens
	// before the row-count baseline is taken, so the baseline measures the write
	// under test and nothing else.
	writes := []struct {
		name    string
		arrange func(t *testing.T, g *gorm.DB) func(ctx context.Context, w Writer, opt Option) error
	}{
		{"Create", func(t *testing.T, g *gorm.DB) func(context.Context, Writer, Option) error {
			return func(ctx context.Context, w Writer, opt Option) error {
				return w.Create(ctx, newUser("Alice", "admin"), opt)
			}
		}},
		{"Update", func(t *testing.T, g *gorm.DB) func(context.Context, Writer, Option) error {
			u := mustCreateUser(t, g, newUser("Bob", "admin"))
			return func(ctx context.Context, w Writer, opt Option) error {
				u.Email = "changed@example.com"
				return w.Update(ctx, u, WithFieldMasks("email"), opt)
			}
		}},
		{"Delete", func(t *testing.T, g *gorm.DB) func(context.Context, Writer, Option) error {
			u := mustCreateUser(t, g, newUser("Carol", "admin"))
			return func(ctx context.Context, w Writer, opt Option) error {
				return w.Delete(ctx, u, opt)
			}
		}},
	}

	hooks := []struct {
		name string
		opt  func(calls *int) Option
	}{
		{"WithBeforeWrite", func(calls *int) Option {
			return WithBeforeWrite(func(context.Context, Reader, Writer, any) error {
				*calls++
				return nil
			})
		}},
		{"WithAfterWrite", func(calls *int) Option {
			return WithAfterWrite(func(context.Context, Reader, Writer, any) error {
				*calls++
				return nil
			})
		}},
	}

	for _, wr := range writes {
		for _, h := range hooks {
			t.Run(wr.name+"/"+h.name, func(t *testing.T) {
				db, g := setupDB(t)
				mustCreateDefaultRoles(t, g)
				act := wr.arrange(t, g)
				before := countUserRows(t, g)

				calls := 0
				err := db.DoTx(ctx, func(ctx context.Context, _ Reader, w Writer) error {
					return act(ctx, w, h.opt(&calls))
				})

				require.Error(t, err)
				require.True(t, errors.IsInvalidArgument(err), "want invalid argument, got %v", err)
				require.Zero(t, calls, "the hook must never be invoked")
				require.Equal(t, before, countUserRows(t, g),
					"the rejected write must not change the table")
			})
		}
	}
}
