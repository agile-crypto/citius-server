package db

import (
	"context"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// Migration represents a single versioned schema migration.
// Migrations are applied in ascending ID order by [Migrator.Migrate].
type Migration struct {
	// ID must be globally unique and lexicographically sortable.
	// Recommended format: "20260101120000_create_keys_table".
	ID string

	// Migrate is the forward migration function. tx is a transaction-scoped *gorm.DB.
	Migrate func(tx *gorm.DB) error

	// Rollback is the reverse migration function. May be nil for irreversible migrations.
	Rollback func(tx *gorm.DB) error
}

// Migrator runs versioned schema migrations against the underlying database.
// Obtain a Migrator via [DB.Migrator], register migrations with [Migrator.Register],
// then apply them with [Migrator.Migrate].
type Migrator struct {
	gdb        *gorm.DB
	migrations []*Migration
}

// Register appends migrations to the Migrator in the order provided.
// May be called multiple times; migrations accumulate across calls.
// Returns the receiver for method chaining.
func (m *Migrator) Register(migrations ...Migration) *Migrator { panic("not implemented") }

// Migrate applies all pending migrations in ascending ID order.
// Applied migration IDs are tracked in a "migrations" table managed by gormigrate;
// already-applied migrations are skipped, making this method idempotent.
func (m *Migrator) Migrate(ctx context.Context) error { panic("not implemented") }

// RollbackLast reverts the most recently applied migration.
func (m *Migrator) RollbackLast(ctx context.Context) error { panic("not implemented") }

// RollbackTo reverts all migrations applied at or after migrationID (inclusive),
// in reverse order.
func (m *Migrator) RollbackTo(ctx context.Context, migrationID string) error {
	panic("not implemented")
}

// Ensure import is used.
var _ = errors.CodeInternal
