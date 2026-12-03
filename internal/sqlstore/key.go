package sqlstore

import (
	"context"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"

	"github.com/agile-crypto/citius-core/errors"
	"github.com/agile-crypto/citius-server/internal/db"
	"github.com/agile-crypto/citius-server/internal/key"
)

// KeyRepository implements key.Repository on the storage layer.
//
// Not implemented yet (spec v3 §10, phase D): every method returns
// CodeNotImplemented.
type KeyRepository struct {
	handle  db.Handle
	wrapper wrapping.Wrapper
}

var _ key.Repository = (*KeyRepository)(nil)

// NewKeyRepository returns a KeyRepository over handle. wrapper encrypts and
// decrypts key material at rest.
func NewKeyRepository(handle db.Handle, wrapper wrapping.Wrapper) *KeyRepository {
	return &KeyRepository{handle: handle, wrapper: wrapper}
}

func notImplemented(ctx context.Context, op errors.Op) error {
	return errors.New(ctx, op, errors.CodeNotImplemented, "sqlstore: key repository not implemented yet")
}

// ── Reads ──

// GetKeyByID implements key.ReadOnlyRepository.
func (r *KeyRepository) GetKeyByID(ctx context.Context, _ string) (*key.Key, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).GetKeyByID")
}

// GetKeyByName implements key.ReadOnlyRepository.
func (r *KeyRepository) GetKeyByName(ctx context.Context, _ string) (*key.Key, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).GetKeyByName")
}

// ListKeys implements key.ReadOnlyRepository.
func (r *KeyRepository) ListKeys(ctx context.Context) ([]*key.Key, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).ListKeys")
}

// ListKeysWithPrefix returns all stored keys under prefix. It is part of
// citius-core's key.ReadOnlyRepository, which this type implements once the SQL
// adapter moves onto citius-core's key package.
func (r *KeyRepository) ListKeysWithPrefix(ctx context.Context, _ string) ([]*key.Key, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).ListKeysWithPrefix")
}

// GetVersion implements key.ReadOnlyRepository.
func (r *KeyRepository) GetVersion(ctx context.Context, _ string, _ uint32) (*key.Version, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).GetVersion")
}

// GetCurrentVersion implements key.ReadOnlyRepository.
func (r *KeyRepository) GetCurrentVersion(ctx context.Context, _ string) (*key.Version, error) {
	return nil, notImplemented(ctx, "sqlstore.(KeyRepository).GetCurrentVersion")
}

// ── Writes ──

// CreateKey implements key.WriteOnlyRepository: the key and its initial
// version in one transaction (INSERT key + INSERT version).
func (r *KeyRepository) CreateKey(ctx context.Context, _ *key.Key, _ *key.Version, _ ...key.Option) error {
	return notImplemented(ctx, "sqlstore.(KeyRepository).CreateKey")
}

// UpdateKey implements key.WriteOnlyRepository.
func (r *KeyRepository) UpdateKey(ctx context.Context, _ *key.Key, _ ...key.Option) error {
	return notImplemented(ctx, "sqlstore.(KeyRepository).UpdateKey")
}

// AddVersion implements key.WriteOnlyRepository: in one transaction, read the
// key, check the version number follows the current one, insert the version and
// advance the key's current version under a version guard.
func (r *KeyRepository) AddVersion(ctx context.Context, _ *key.Version, _ ...key.Option) error {
	return notImplemented(ctx, "sqlstore.(KeyRepository).AddVersion")
}

// DeleteKey implements key.WriteOnlyRepository: the key and all its versions.
func (r *KeyRepository) DeleteKey(ctx context.Context, _ string) error {
	return notImplemented(ctx, "sqlstore.(KeyRepository).DeleteKey")
}
