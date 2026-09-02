package key

import (
	"context"

	db "github.com/agile-crypto/citius-server/internal/dbv2"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
)

type gormRepository struct {
	reader  db.Reader
	writer  db.Writer
	wrapper wrapping.Wrapper
}

// Atomically persists a key along with its initial current version in storage. The
// version number of the initial version must match the current version of the key.
//
// Returns CodeAlreadyExists if a key with the same PublicID already exists.
//
// Implementation contract:
//   - In-memory store: single lock covers both key + version insert
//   - SQL store: single transaction (INSERT key + INSERT version)
//
// This enforces the aggregate invariant: no Key can exist without at
// least one Version.
//
// Allowed options:
//   - withVetForWrite (optional): defaults to true
func (r *gormRepository) CreateKey(ctx context.Context, key *Key, initialVersion *Version, opt ...Option) error {
	err := r.writer.DoTx(ctx, func(_ context.Context, _ db.Reader, w db.Writer) error {
		// Implementation for creating key and initial version
		return nil
	})
	return err
}

// ── Key metadata reads ──

// GetKey retrieves a key by public ID (metadata only, no material).
func (r *gormRepository) GetKey(ctx context.Context, id string) (*Key, error) {
	panic("Unimplemented")
}

// ListKeys returns all stored keys as full domain objects.
func (r *gormRepository) ListKeys(ctx context.Context) ([]*Key, error) {
	panic("Unimplemented")
}

// ── Key metadata updates (lifecycle, policy) ──

// UpdateKey replaces the stored key metadata. The key must already exist.
func (r *gormRepository) UpdateKey(ctx context.Context, k *Key, opt ...Option) error {
	panic("Unimplemented")
}

// ── Aggregate deletion ──

// DeleteKey removes a key AND all its associated versions (cascade).
func (r *gormRepository) DeleteKey(ctx context.Context, id string) error {
	panic("Unimplemented")
}

// ── Version operations (parent Key must exist) ──
// Stores a key version. The parent key must already exist. By default,
// this current version will be set to be the new current version of the parent
// key. The version number must be exactly 1 greater than the current
// version of the parent key.
//
// Only the key orchestrator calls these. External access to key material
// goes through KeyOrchestrator.GetKeyWithMaterial(), which enforces
// lifecycle checks (IsTerminal, CanPerformCrypto).
//
// Used by RotateKey to add subsequent versions to an existing key.
// For the first version, use CreateKey instead.
//
// Implementation contract:
//   - In-memory store: hold lock across read + write
//   - SQL store: use a transaction (SELECT FOR UPDATE + INSERT + UPDATE)
//
// This prevents race conditions in RotateKey/TransformKey by generating
// the version number and updating atomically.
//
// Allowed options:
//   - withVetForWrite (optional): defaults to true
func (r *gormRepository) AddVersion(ctx context.Context, version *Version, opt ...Option) error {
	panic("Unimplemented")
}

// GetVersion retrieves a specific version of a key by version number.
func (r *gormRepository) GetVersion(ctx context.Context, keyID string, versionNum uint32) (*Version, error) {
	panic("Unimplemented")
}

// Retrieves the current version of a key by public ID.
func (r *gormRepository) GetCurrentVersion(ctx context.Context, keyID string) (*Version, error) {
	panic("Unimplemented")
}
