package db

// Test helpers for the internal/db package.
//
// All test files in this package (package db) may use these helpers directly
// because they are compiled only during `go test`.
//
// # SQLite dependency
//
// Tests require the GORM SQLite driver. Add it to go.mod before running:
//
//	go get gorm.io/driver/sqlite
//
// Each test gets its own SQLite file under internal/db/testdb/<TestName>.db,
// created by setupDB and removed automatically at the end of the test.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.ibm.com/citius/citius-server/internal/core"
)

// ---------------------------------------------------------------------------
// Test models
// ---------------------------------------------------------------------------

// User is a simple GORM model used exclusively by tests in this package.
// The primary key is a prefixed ULID (e.g. "usr_01HX...") set by the caller.
type User struct {
	PublicID  string    `gorm:"primaryKey;not null;type:text"     json:"public_id"`
	Name      string    `gorm:"not null;type:text"                json:"name"`
	Email     string    `gorm:"type:text"                         json:"email"`
	Version   int       `gorm:"not null;default:1"                json:"version"`
	CreatedAt time.Time `gorm:"not null;autoCreateTime"           json:"created_at"`
	UpdatedAt time.Time `gorm:"not null;autoUpdateTime"           json:"updated_at"`
}

// TableName fixes the GORM table name so it is independent of the struct name.
func (User) TableName() string { return "users" }

// VetForWrite implements [core.VetForWriter]. It rejects models with an empty Name.
func (u *User) VetForWrite(_ context.Context, op core.WriteOp) error {
	if u.Name == "" {
		return &vetError{msg: "user: Name must not be empty"}
	}
	return nil
}

// Role is a simple GORM model used exclusively by tests in this package.
type Role struct {
	PublicID  string    `gorm:"primaryKey;not null;type:text" json:"public_id"`
	Name      string    `gorm:"not null;type:text"            json:"name"`
	CreatedAt time.Time `gorm:"not null;autoCreateTime"       json:"created_at"`
	UpdatedAt time.Time `gorm:"not null;autoUpdateTime"       json:"updated_at"`
}

// TableName fixes the GORM table name.
func (Role) TableName() string { return "roles" }

// vetError is a lightweight error type used by VetForWrite stubs in tests.
type vetError struct{ msg string }

func (e *vetError) Error() string { return e.msg }

// ---------------------------------------------------------------------------
// DB setup / teardown
// ---------------------------------------------------------------------------

// testdbDir is the directory that holds per-test SQLite files.
const testdbDir = "testdb"

// setupDB opens a *DB backed by a per-test SQLite file.
//
// The file is placed at internal/db/testdb/<sanitisedTestName>.db.
// Auto-migration for User, Role, and OplogEntry is applied so tests can
// insert rows without managing schema themselves.
// The database is closed and its file deleted automatically when t ends.
func setupDB(t *testing.T, opt ...Option) *DB {
	t.Helper()

	if err := os.MkdirAll(testdbDir, 0o755); err != nil {
		t.Fatalf("setupDB: create testdb dir: %v", err)
	}

	// Sanitise the test name for use as a filename.
	safeName := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(t.Name())
	dbPath := filepath.Join(testdbDir, safeName+".db")

	d, err := New(context.Background(), sqlite.Open(dbPath), opt...)
	if err != nil {
		t.Fatalf("setupDB: db.New: %v", err)
	}

	// Auto-migrate test models and the oplog table.
	if err := d.underlying.AutoMigrate(&User{}, &Role{}, &OplogEntry{}); err != nil {
		_ = d.Close()
		t.Fatalf("setupDB: AutoMigrate: %v", err)
	}

	t.Cleanup(func() {
		_ = d.Close()
		_ = os.Remove(dbPath)
	})

	return d
}

// setupSwapSafeDB is like setupDB but returns a *SwapSafeDB.
func setupSwapSafeDB(t *testing.T, opt ...Option) *SwapSafeDB {
	t.Helper()
	return NewSwapSafe(setupDB(t, opt...))
}

// openRawGORM opens a raw *gorm.DB (not a *db.DB) against an independent SQLite file.
// SQLite filename is obtained by merging the test name with the given label.
// Useful for Swap tests that need a second connection.
func openRawGORM(t *testing.T, label string) *gorm.DB {
	t.Helper()

	if err := os.MkdirAll(testdbDir, 0o755); err != nil {
		t.Fatalf("openRawGORM: %v", err)
	}

	safeName := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(t.Name())
	dbPath := filepath.Join(testdbDir, safeName+"_"+label+".db")

	g, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("openRawGORM: %v", err)
	}

	if err := g.AutoMigrate(&User{}, &Role{}); err != nil {
		t.Fatalf("openRawGORM: AutoMigrate: %v", err)
	}

	t.Cleanup(func() { _ = os.Remove(dbPath) })

	return g
}

// ---------------------------------------------------------------------------
// Row factories
// ---------------------------------------------------------------------------

// newUser returns a *User with a generated primary key and the given name.
// Email defaults to name + "@example.com".
func newUser(name string) *User {
	return &User{
		PublicID: core.NewID("usr_"),
		Name:     name,
		Email:    name + "@example.com",
		Version:  1,
	}
}

// newRole returns a *Role with a generated primary key and the given name.
func newRole(name string) *Role {
	return &Role{
		PublicID: core.NewID("rol_"),
		Name:     name,
	}
}

// ---------------------------------------------------------------------------
// Must-* helpers (fail-fast inserts)
// ---------------------------------------------------------------------------

// mustCreateUser inserts u into the database via db.Create and fails the test
// immediately on any error.
func mustCreateUser(t *testing.T, w Writer, u *User) {
	t.Helper()
	require.NoError(t, w.Create(context.Background(), u), "mustCreateUser")
}

// mustCreateRole inserts r into the database via db.Create and fails the test
// immediately on any error.
func mustCreateRole(t *testing.T, w Writer, r *Role) {
	t.Helper()
	require.NoError(t, w.Create(context.Background(), r), "mustCreateRole")
}

// ---------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------

// requireUser looks up a User by ID and returns it. Fails the test if not found.
func requireUser(t *testing.T, r Reader, id string) *User {
	t.Helper()
	var u User
	require.NoError(t, r.LookupByID(context.Background(), &u, id), "requireUser lookup")
	return &u
}

// requireUserGone asserts that the user with the given ID does not exist.
func requireUserGone(t *testing.T, r Reader, id string) {
	t.Helper()
	var u User
	err := r.LookupByID(context.Background(), &u, id)
	require.Error(t, err, "requireUserGone: expected not-found error")
}

// ---------------------------------------------------------------------------
// Stub CircuitBreaker for circuit-breaker tests
// ---------------------------------------------------------------------------

// stubBreaker is a minimal in-process CircuitBreaker stub.
// Set Open = true to simulate an open circuit.
type stubBreaker struct {
	Open    bool
	execErr error // returned by Execute when Open is true
}

func (s *stubBreaker) Execute(_ context.Context, fn func() error) error {
	if s.Open {
		if s.execErr != nil {
			return s.execErr
		}
		return &vetError{msg: "circuit open"}
	}
	return fn()
}

func (s *stubBreaker) State() CircuitState {
	if s.Open {
		return CircuitOpen
	}
	return CircuitClosed
}

// ---------------------------------------------------------------------------
// Stub VetForWriter that always rejects
// ---------------------------------------------------------------------------

// alwaysInvalidUser embeds User but overrides VetForWrite to always return an error,
// regardless of field values. Useful for testing WithSkipVetForWrite.
type alwaysInvalidUser struct {
	User
}

func (a *alwaysInvalidUser) VetForWrite(_ context.Context, _ core.WriteOp) error {
	return &vetError{msg: "alwaysInvalidUser: validation always fails"}
}
