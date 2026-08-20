package dbv2

// Test helpers for the dbv2 package.
//
// Every test file in this package may use these directly; they compile only under
// `go test`.
//
// # Arrange with raw GORM, act through the layer
//
// The helpers deliberately split in two. Arrangement (openRawGORM, mustCreateUser,
// mustCreateRole) and raw assertions (requireUserRow, requireUserRowGone) go
// straight to GORM; only the act step and the layer-level assertions
// (requireUser, requireUserGone) go through [Reader] / [Writer].
//
// This matters for a test suite whose job is to verify the layer: seeding rows
// through the same Create path a test is exercising makes a failure ambiguous —
// the arrange step and the act step fail together and neither is isolated. It is
// also what lets these helpers work while the layer is still stubbed.
//
// # Test database
//
// Each test gets its own SQLite file under internal/dbv2/testdb/<TestName>.db,
// auto-migrated for [User] and [Role] and removed when the test ends. SQLite is
// not the deployment target; it is used because it exercises the same GORM and
// database/sql paths without an external service. Behaviour that depends on
// PostgreSQL semantics (advisory locks, ON CONFLICT targets, SQLSTATE 40001,
// SKIP LOCKED, LSN waits) needs an integration test against Postgres instead, and
// is marked as such in design-docs/testcases.md.

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	stderrors "errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/core"
	testhelper "github.com/agile-crypto/citius-server/internal/dbv2/test"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// ---------------------------------------------------------------------------
// Test models
// ---------------------------------------------------------------------------

// User is a GORM model used exclusively by tests, wrapping the proto in
// internal/dbv2/test. Its primary key is a prefixed ULID (e.g. "usr_01HX…") set by
// the caller, and it carries a version column so optimistic-locking options can
// be exercised.
type User struct {
	*testhelper.User
}

// TableName fixes the table name so it does not depend on the struct name.
func (User) TableName() string { return "users" }

// VetForWrite implements core.VetForWriter, rejecting a User with an empty Name.
// It is what makes the model-side validation path testable.
func (u *User) VetForWrite(_ context.Context, _ core.WriteOp) error {
	if u.GetName() == "" {
		return &vetError{msg: "user: Name must not be empty"}
	}
	return nil
}

// Wraps the proto in internal/dbv2/test. Its primary key is a UINT.
type UserMetadata struct {
	*testhelper.UserMetadata
}

// TableName fixes the table name so it does not depend on the struct name.
func (UserMetadata) TableName() string { return "user_metadata" }

// VetForWrite implements core.VetForWriter, rejecting a UserMetadata with an empty Key.
// It is what makes the model-side validation path testable.
func (u *UserMetadata) VetForWrite(_ context.Context, _ core.WriteOp) error {
	if u.GetKey() == "" {
		return &vetError{msg: "user metadata: Key must not be empty"}
	}
	return nil
}

// Role is a second GORM model used by tests, for cases that need two tables — a
// multi-write transaction, or a bulk delete that must leave another table alone.
// It intentionally does not implement core.VetForWriter, so the "model has no
// validator" path is covered too.
type Role struct {
	*testhelper.Role
}

// TableName fixes the table name so it does not depend on the struct name.
func (Role) TableName() string { return "roles" }

// vetError is the error type returned by validation stubs in tests.
type vetError struct{ msg string }

func (e *vetError) Error() string { return e.msg }

// alwaysInvalidUser embeds [User] and overrides VetForWrite to fail regardless of
// field values, so tests can distinguish "the model rejected this value" from
// "validation ran at all" — needed to verify WithSkipVetForWrite.
type alwaysInvalidUser struct {
	User
}

// VetForWrite always fails.
func (a *alwaysInvalidUser) VetForWrite(_ context.Context, _ core.WriteOp) error {
	return &vetError{msg: "alwaysInvalidUser: validation always fails"}
}

// testModels is every schema the test databases are migrated for.
//
// One list, used by both dialects' setup and by the PostgreSQL truncation, so a
// model added here reaches every test database without a second edit — and cannot
// be migrated on one dialect but forgotten on the other.
var testModels = []any{&User{}, &Role{}, &UserMetadata{}}

// ---------------------------------------------------------------------------
// Database setup
// ---------------------------------------------------------------------------

// testdbDir holds the per-test SQLite files.
const testdbDir = "testdb"

// testDBPath returns the SQLite path for the running test, suffixed with label
// when a test needs more than one database (a Swap test needs two).
func testDBPath(t *testing.T, label string) string {
	t.Helper()

	if err := os.MkdirAll(testdbDir, 0o755); err != nil {
		t.Fatalf("testDBPath: create %s: %v", testdbDir, err)
	}

	safeName := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(t.Name())
	if label != "" {
		safeName += "_" + label
	}
	return filepath.Join(testdbDir, safeName+".db")
}

// openTestDB opens a *[DB] against a per-test SQLite file through [Open],
// auto-migrates [User], [Role] and [UserMetadata], and registers the cleanup that
// closes the connection and deletes the file.
//
// It goes through [Open] rather than wrapping a hand-built *gorm.DB so that the
// suite exercises the same GORM configuration production does — error
// translation and the UTC clock among it. A handle configured differently from
// the real one turns a translation bug into a passing test.
//
// label distinguishes multiple databases within one test; pass "" for the
// primary one.
//
// The returned *gorm.DB is the same underlying handle, exposed for arrangement
// and raw assertions.
func openTestDB(t *testing.T, label string, opt ...Option) (*DB, *gorm.DB) {
	t.Helper()

	dbPath := testDBPath(t, label)

	db, err := Open(context.Background(), DBNameSQLite, dbPath, opt...)
	if err != nil {
		t.Fatalf("openTestDB(%q): open: %v", label, err)
	}

	if err := db.underlying.AutoMigrate(testModels...); err != nil {
		t.Fatalf("openTestDB(%q): AutoMigrate: %v", label, err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		_ = os.Remove(dbPath)
	})

	return db, db.underlying
}

// openRawGORM returns only the raw handle of [openTestDB].
//
// This is the arrangement and raw-assertion handle, and the second connection
// that [SwapSafeDB.Swap] tests swap in.
func openRawGORM(t *testing.T, label string) *gorm.DB {
	t.Helper()

	_, g := openTestDB(t, label)
	return g
}

// setupDB returns a *[DB] over a freshly migrated per-test SQLite database,
// together with the raw handle for arrangement and raw assertions.
func setupDB(t *testing.T, opt ...Option) (*DB, *gorm.DB) {
	t.Helper()

	return openTestDB(t, "", opt...)
}

// ---------------------------------------------------------------------------
// PostgreSQL test database
// ---------------------------------------------------------------------------

// Environment read by the [PG] tests. Everything defaults to the local
// development container, so a developer with it running needs only POSTGRES=1.
const (
	envPostgres = "POSTGRES"

	envPGHost     = "PGHOST"
	envPGPort     = "PGPORT"
	envPGUser     = "PGUSER"
	envPGPassword = "PGPASSWORD"
	envPGDatabase = "PGDATABASE"

	defaultPGHost     = "127.0.0.1"
	defaultPGPort     = "5433"
	defaultPGUser     = "citius"
	defaultPGPassword = "citius"
	defaultPGDatabase = "citius_test"
)

// postgresEnabled reports whether the [PG] tests must run.
//
// The switch is binary and opt-in: POSTGRES=1 means a server is available and
// every [PG] test is expected to run against it. Anything else skips them, so the
// default `go test` run needs no external service.
func postgresEnabled() bool {
	return os.Getenv(envPostgres) == "1"
}

// envOr returns the environment value for key, or def when it is unset or empty.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// postgresDSN builds the connection string from the standard libpq variables.
func postgresDSN() string {
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		envOr(envPGHost, defaultPGHost),
		envOr(envPGPort, defaultPGPort),
		envOr(envPGUser, defaultPGUser),
		envOr(envPGPassword, defaultPGPassword),
		envOr(envPGDatabase, defaultPGDatabase))
}

// pgTables are the tables the PostgreSQL tests own, derived from [testModels] so
// the two cannot drift apart. Order is irrelevant: they are truncated in one
// statement, with CASCADE.
var pgTables = func() []string {
	names := make([]string, 0, len(testModels))
	for _, m := range testModels {
		names = append(names, m.(interface{ TableName() string }).TableName())
	}
	return names
}()

// setupPostgresDB returns a *[DB] over the PostgreSQL test database, skipping the
// test when POSTGRES is not 1.
//
// Unlike [setupDB] the database is shared rather than per-test, so the tables are
// emptied on the way in as well as on the way out: a test must not inherit rows
// from whichever test ran before it, and must not leave any behind.
func setupPostgresDB(t *testing.T, opt ...Option) (*DB, *gorm.DB) {
	t.Helper()

	if !postgresEnabled() {
		t.Skipf("%s is not 1: skipping PostgreSQL integration test", envPostgres)
	}

	db, err := Open(context.Background(), DBNamePostgres, postgresDSN(), opt...)
	if err != nil {
		t.Fatalf("setupPostgresDB: open %s: %v", postgresDSN(), err)
	}

	if err := db.underlying.AutoMigrate(testModels...); err != nil {
		t.Fatalf("setupPostgresDB: AutoMigrate: %v", err)
	}

	truncatePostgres(t, db.underlying)
	t.Cleanup(func() {
		truncatePostgres(t, db.underlying)
		_ = db.Close()
	})

	return db, db.underlying
}

// truncatePostgres empties the test tables.
func truncatePostgres(t *testing.T, g *gorm.DB) {
	t.Helper()

	stmt := "TRUNCATE " + strings.Join(pgTables, ", ") + " RESTART IDENTITY CASCADE"
	if err := g.Exec(stmt).Error; err != nil {
		t.Fatalf("truncatePostgres: %v", err)
	}
}

// setupSwapSafeDB is [setupDB] wrapped in a *[SwapSafeDB].
func setupSwapSafeDB(t *testing.T, opt ...Option) (*SwapSafeDB, *gorm.DB) {
	t.Helper()

	d, g := setupDB(t, opt...)
	return NewSwapSafe(d), g
}

// ---------------------------------------------------------------------------
// Row factories
// ---------------------------------------------------------------------------

// newUser returns an unsaved *[User] with a generated primary key and the given
// name. Email is derived from name, Version is set to 1, and active is set to true.
// The role is looked up in defaultRoles, or in the provided roles slice if not found.
func newUser(name string, role string, roles ...*Role) *User {
	r, ok := defaultRoles[role]
	if !ok {
		for _, r0 := range roles {
			if r0.Name == role {
				r = r0
				ok = true
				break
			}
			if !ok {
				panic("newUser: unknown role " + role)
			}
		}
	}
	return &User{
		User: &testhelper.User{
			PublicId: core.NewID("usr_"),
			Name:     name,
			Email:    name + "@example.com",
			Version:  1,
			RoleId:   r.PublicId,
			Active:   true,
		},
	}
}

// newRole returns an unsaved *[Role] with a generated primary key and the given
// name.
func newRole(name string) *Role {
	return &Role{
		Role: &testhelper.Role{
			PublicId: core.NewID("rol_"),
			Name:     name,
		},
	}
}

// ---------------------------------------------------------------------------
// Arrangement helpers (raw GORM)
// ---------------------------------------------------------------------------

// mustCreateUser inserts u through raw GORM, failing the test on error.
//
// Use it to arrange state. Tests that exercise [Writer.Create] call the layer
// directly instead.
func mustCreateUser(t *testing.T, g *gorm.DB, u *User) *User {
	t.Helper()
	require.NoError(t, g.Create(u).Error, "mustCreateUser(%s)", u.PublicId)
	return u
}

// mustCreateRole inserts r through raw GORM, failing the test on error.
func mustCreateRole(t *testing.T, g *gorm.DB, r *Role) *Role {
	t.Helper()
	require.NoError(t, g.Create(r).Error, "mustCreateRole(%s)", r.PublicId)
	return r
}

// mustCreateUsers inserts one user per name through raw GORM and returns them in
// order, for tests that need several rows to filter, order or page over.
func mustCreateUsers(t *testing.T, g *gorm.DB, namesToRole map[string]string, additionalRoles ...*Role) []*User {
	t.Helper()
	users := make([]*User, 0, len(namesToRole))
	for name, role := range namesToRole {
		users = append(users, mustCreateUser(t, g, newUser(name, role, additionalRoles...)))
	}
	return users
}

var defaultRoles = map[string]*Role{
	"admin": newRole("admin"),
	"user":  newRole("user"),
	"group": newRole("group"),
}

func mustCreateDefaultRoles(t *testing.T, g *gorm.DB) []*Role {
	t.Helper()
	roles := make([]*Role, 0, len(defaultRoles))
	for _, role := range defaultRoles {
		roles = append(roles, mustCreateRole(t, g, role))
	}
	return roles
}

// Create the following users with associated roles:
//
//	Name    | Role
//	--------+-------
//	Alice   | admin
//	Bob     | user
//	Charlie | user
//	Dave    | group
func mustCreateSampleUsersWithRoles(t *testing.T, g *gorm.DB) ([]*User, []*Role) {
	t.Helper()
	roles := mustCreateDefaultRoles(t, g)
	rolesByName := map[string]*Role{}
	for _, r := range roles {
		rolesByName[r.Name] = r
	}
	userRoles := map[string]string{
		"Alice":   "admin",
		"Bob":     "user",
		"Charlie": "user",
		"Dave":    "group",
	}
	users := mustCreateUsers(t, g, userRoles, roles...)
	return users, roles
}

// ---------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------

// requireUser asserts through the layer that a user with the given id exists, and
// returns it. Use it when the read path is part of what is being verified.
func requireUser(t *testing.T, r Reader, id string) *User {
	t.Helper()

	var u User
	require.NoError(t, r.LookupByID(context.Background(), &u, id),
		"requireUser(%s): expected the row to be found", id)
	return &u
}

// requireUserGone asserts through the layer that no user with the given id
// exists, and that the failure is a not-found rather than any other error.
func requireUserGone(t *testing.T, r Reader, id string) {
	t.Helper()

	var u User
	err := r.LookupByID(context.Background(), &u, id)
	require.Error(t, err, "requireUserGone(%s): expected an error", id)
	require.True(t, errors.IsNotFound(err),
		"requireUserGone(%s): expected a not-found error, got %v", id, err)
}

// requireUserRow asserts with raw GORM that the row exists, and returns it.
//
// Use it to verify the effect of a write without routing the check back through
// the layer under test — a write that silently did nothing and a read that
// silently found nothing would otherwise cancel out.
func requireUserRow(t *testing.T, g *gorm.DB, id string) *User {
	t.Helper()

	var u User
	require.NoError(t, g.Where("public_id = ?", id).First(&u).Error,
		"requireUserRow(%s): expected the row to exist", id)
	return &u
}

// requireUserRowGone asserts with raw GORM that no such row exists.
func requireUserRowGone(t *testing.T, g *gorm.DB, id string) {
	t.Helper()

	var count int64
	require.NoError(t, g.Model(&User{}).Where("public_id = ?", id).Count(&count).Error,
		"requireUserRowGone(%s): count failed", id)
	require.Zero(t, count, "requireUserRowGone(%s): expected no row", id)
}

// countUserRows returns the number of rows in the users table, for assertions
// that a write inserted nothing or that a bulk delete removed the right number.
func countUserRows(t *testing.T, g *gorm.DB) int64 {
	t.Helper()

	var count int64
	require.NoError(t, g.Model(&User{}).Count(&count).Error, "countUserRows")
	return count
}

// provokeSQLiteBusy returns a genuine SQLITE_BUSY from the driver.
//
// SQLite serializes writers with a database-level lock, so a second connection
// writing while the first holds a write transaction is refused. Two details make
// it deterministic: _busy_timeout=0, since the driver otherwise waits five
// seconds and the write eventually succeeds, and _txlock=immediate, which takes
// the write lock at BEGIN rather than at the first write.
func provokeSQLiteBusy(t *testing.T) error {
	t.Helper()

	ctx := context.Background()
	dsn := "file:" + testDBPath(t, "busy") + "?_busy_timeout=0&_txlock=immediate"

	holder, err := Open(ctx, DBNameSQLite, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	require.NoError(t, holder.underlying.AutoMigrate(&Role{}))

	other, err := Open(ctx, DBNameSQLite, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })

	tx := holder.underlying.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, tx.Exec(
		"INSERT INTO roles (public_id, name) VALUES ('rol_holder','holder')").Error)

	busy := other.underlying.Exec(
		"INSERT INTO roles (public_id, name) VALUES ('rol_other','other')").Error
	require.Error(t, busy, "the second writer must be refused while the first holds the lock")
	return busy
}

// ---------------------------------------------------------------------------
// A driver whose ROLLBACK fails
// ---------------------------------------------------------------------------
//
// A failed rollback cannot be provoked from above: closing the pool leaves the
// transaction's own connection alive, and cancelling the context makes
// database/sql roll back for us. The only place the failure can come from is the
// driver, so these types wrap the registered SQLite driver and report an error
// from Rollback while still performing the real one — the connection is left
// clean, and only the error the layer sees is a lie.

// errRollbackRefused is what the wrapped driver reports from Rollback.
var errRollbackRefused = stderrors.New("simulated rollback failure")

// failRollbackDriverName is the name the wrapper is registered under. Registering
// twice panics, so it happens once per process.
const failRollbackDriverName = "sqlite3_failrollback"

// registerFailRollback registers the wrapper around the driver behind the SQLite
// dialector, and returns the switch that arms it.
var registerFailRollback = sync.OnceValue(func() *atomic.Bool {
	// The base driver is reached through a throwaway handle rather than by
	// importing the driver package, which is otherwise only an indirect
	// dependency here.
	base, err := sql.Open(sqliteDriverName, ":memory:")
	if err != nil {
		panic("registerFailRollback: open base driver: " + err.Error())
	}
	defer func() { _ = base.Close() }()

	fail := &atomic.Bool{}
	sql.Register(failRollbackDriverName, failRollbackDriver{Driver: base.Driver(), fail: fail})
	return fail
})

// sqliteDriverName is the database/sql name gorm.io/driver/sqlite registers.
const sqliteDriverName = "sqlite3"

// failRollbackDialector returns the arming switch and a dialector over a per-test
// SQLite file that speaks through the wrapper.
func failRollbackDialector(t *testing.T) (*atomic.Bool, gorm.Dialector) {
	t.Helper()

	fail := registerFailRollback()
	fail.Store(false)

	dbPath := testDBPath(t, "failrollback")
	t.Cleanup(func() { _ = os.Remove(dbPath) })

	return fail, sqlite.New(sqlite.Config{
		DriverName: failRollbackDriverName,
		DSN:        dbPath,
	})
}

// failRollbackDriver hands out connections whose transactions fail to roll back
// while fail is set.
type failRollbackDriver struct {
	driver.Driver
	fail *atomic.Bool
}

// Open wraps the connection the base driver returns.
func (d failRollbackDriver) Open(name string) (driver.Conn, error) {
	c, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return failRollbackConn{Conn: c, fail: d.fail}, nil
}

// failRollbackConn wraps every transaction it begins.
type failRollbackConn struct {
	driver.Conn
	fail *atomic.Bool
}

// Begin wraps the transaction the base connection begins.
func (c failRollbackConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	if err != nil {
		return nil, err
	}
	return failRollbackTx{Tx: tx, fail: c.fail}, nil
}

// BeginTx forwards the isolation level and read-only flag when the base
// connection supports them, so the wrapper does not quietly downgrade a
// transaction the layer asked for.
func (c failRollbackConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	beginner, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return c.Begin()
	}
	tx, err := beginner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return failRollbackTx{Tx: tx, fail: c.fail}, nil
}

// failRollbackTx performs the real rollback and then lies about the outcome.
type failRollbackTx struct {
	driver.Tx
	fail *atomic.Bool
}

// Rollback rolls back for real, then reports [errRollbackRefused] while armed.
func (t failRollbackTx) Rollback() error {
	err := t.Tx.Rollback()
	if t.fail.Load() {
		return errRollbackRefused
	}
	return err
}

// ---------------------------------------------------------------------------
// Stubs
// ---------------------------------------------------------------------------

// stubBreaker is a [CircuitBreaker] whose state the test sets directly, so
// breaker behaviour can be verified without depending on a real breaker's
// thresholds or timing.
type stubBreaker struct {
	// Open makes Execute reject without calling fn.
	Open bool

	// HalfOpen makes State report CircuitHalfOpen while still admitting calls.
	HalfOpen bool

	// ExecErr is returned instead of the default when Open is true.
	ExecErr error

	// Calls counts Execute invocations, including rejected ones.
	Calls int

	// Passed counts invocations that actually ran fn.
	Passed int
}

// Execute records the call and either rejects it or runs fn.
func (s *stubBreaker) Execute(_ context.Context, fn func() error) error {
	s.Calls++
	if s.Open {
		if s.ExecErr != nil {
			return s.ExecErr
		}
		return &vetError{msg: "circuit open"}
	}
	s.Passed++
	return fn()
}

// State reports the state the test configured.
func (s *stubBreaker) State() CircuitState {
	switch {
	case s.Open:
		return CircuitOpen
	case s.HalfOpen:
		return CircuitHalfOpen
	default:
		return CircuitClosed
	}
}

var _ CircuitBreaker = (*stubBreaker)(nil)

// stubBackoff is a [Backoff] that records the attempt numbers it was asked about
// and returns a fixed delay, so retry tests can assert the sequence of attempts
// without waiting on real delays.
type stubBackoff struct {
	// Delay is returned for every attempt; keep it at or near zero to keep tests
	// fast.
	Delay time.Duration

	// Attempts records every attempt number passed to Next, in order.
	Attempts []int
}

// Next records attempt and returns Delay.
func (s *stubBackoff) Next(attempt int) time.Duration {
	s.Attempts = append(s.Attempts, attempt)
	return s.Delay
}

var _ Backoff = (*stubBackoff)(nil)

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

// captureLogs redirects the default slog logger to a buffer for the duration of
// the test and returns it, so logger tests can assert on emitted records.
//
// level sets the minimum level captured; pass slog.LevelDebug to capture
// everything the layer emits.
func captureLogs(t *testing.T, level slog.Level) *bytes.Buffer {
	t.Helper()

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	return &buf
}
