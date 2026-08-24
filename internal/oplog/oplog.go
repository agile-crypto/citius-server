package oplog

import (
	"github.com/agile-crypto/citius-server/gen/go/server/store"
)

// Entry is one atomic mutation of the storage: the operations of a single
// transaction, sealed together, sequenced within a domain, and chained to their
// predecessor.
type Entry struct {
	*store.OplogEntry
}

// Metadata is a key/value pair carrying queryable context (actor, request id,
// scope) alongside an [Entry].
type Metadata struct {
	*store.Metadata
}

// TableName overrides the default table name for GORM to use "oplog_entries".
func (e *Entry) TableName() string {
	return "oplog_entries"
}

// TableName overrides the default table name for GORM to use "oplog_metadata".
func (m *Metadata) TableName() string {
	return "oplog_metadata"
}
