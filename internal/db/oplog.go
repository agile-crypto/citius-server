package db

import (
	"context"

	pbs "github.ibm.com/citius/citius-server/gen/go/messages"
	"github.ibm.com/citius/citius-server/gen/go/store"
	"github.ibm.com/citius/citius-server/internal/errors"
	"google.golang.org/protobuf/proto"
)

// OplogEntry is the domain-layer struct representing an oplog record.
type OplogEntry struct {
	*store.OplogEntry
}

type Metadata map[string]string

// Creates an oplog entry with the given version, domain and initial set of operations.
// Operations are sealed and cannot be updated after the entry is created. The MAC is not
// computed by this function; the caller must call computeMAC before writing the entry to the database.
//
// Available options:
//   - [WithDomain] — set the oplog domain for sharding. Oplogs with the same domain are stored in the same table. The default is "global".
func NewOplogEntry(ctx context.Context, version uint32, operations []*pbs.Operation, opts ...Option) (*OplogEntry, error) {
	const op = "db.NewOplogEntry"
	opt := getOpts(opts...)
	ops := pbs.Operations{Ops: operations}
	opsBytes, err := proto.Marshal(&ops)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return &OplogEntry{
		OplogEntry: &store.OplogEntry{
			Version:    version,
			Domain:     opt.withDomain,
			Operations: opsBytes,
		},
	}, nil
}

// TableName implements the GORM Tabler interface, fixing the table name to "oplog_entries".
func (OplogEntry) TableName() string { return "oplog_entries" }

// Verify that the stored MAC is valid.
//
// Returns nil if the entry is authentic.
// Returns CodeDataLoss if the MAC does not match (tampering detected).
// Returns CodeInvalidArgument if the entry's MAC is empty.
//
// Available options:
//   - [WithVerifyFn] — function to verify the MAC
//   - [WithBackend] — provider.Backend used to verify the MAC
//     At least one of WithVerifyFn or WithBackend must be provided when oplog is enabled.
func (o *OplogEntry) verifyMAC(ctx context.Context, opts ...Option) error {
	panic("not implemented")
}

// Computes a MAC for this [OplogEntry].
// Update the macKeyID, mac, and macAlgorithm fields of the OplogEntry with the computed values.
// Returns an error if MAC computation fails for any reason.
//
// Available options:
//   - [WithMacFn] — function to compute the MAC
//   - [WithBackend] — provider.Backend used to compute the MAC
//     At least one of WithMacFn or WithBackend must be provided when oplog is enabled.
func (o *OplogEntry) computeMAC(ctx context.Context, keyID string, opts ...Option) error {
	panic("not implemented")
}

// Write the oplog entry to the database using the provided [Writer].
// The table name is derived from the GORM table name for [OplogEntry] and the entry's domain.
// The GORM table name can be overridden with the [WithTableName] option, but the domain suffix is always
// applied (e.g. "oplog_entries_global" for the default domain).
//
// Example: an entry with domain "global" will be written to the "oplog_entries_global" table.
//
// Available options:
//   - [WithTableName]       — override the GORM-derived table name.
//
// Returns an error if the OplogMessage is not provided or if the database operation fails.
func (o *OplogEntry) writeToDB(ctx context.Context, w Writer, opts ...Option) error {
	panic("not implemented")
}

// writeOplogEntry builds and inserts an [OplogEntry] using [Writer].
//
// Available options:
//   - [WithTableName]       — override the GORM-derived table name.
func writeOplogEntry(ctx context.Context, w Writer, entry *OplogEntry, opts ...Option) error {
	panic("not implemented")
}

// Ensure imports are used.
var _ = errors.CodeDataLoss
