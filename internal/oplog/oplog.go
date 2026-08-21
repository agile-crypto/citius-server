package oplog

import (
	"github.com/agile-crypto/citius-server/gen/go/server/store"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

type OpType store.OpType

const (
	OpCreate OpType = OpType(store.OpType_OP_TYPE_CREATE)
	OpUpdate OpType = OpType(store.OpType_OP_TYPE_UPDATE)
	OpDelete OpType = OpType(store.OpType_OP_TYPE_DELETE)
)

// Operation records a database mutation (create, update, delete) on the given type.
// The embedded [proto.Message] is the value of the type:
//   - to create if the operation is CREATE
//   - after the update if the operation is UPDATE
//   - to delete if the operation is DELETE
//
// Operation is itself a proto.Message, and the options set in the Opts field must reflect
// the options used for the database mutation.
type Operation struct {
	proto.Message
	TypeName   string
	OpType     store.OpType
	FieldMasks []string
	NullPaths  []string
	Opts       *structpb.Struct
}

// NewOperation creates a new [Operation] with the given parameters.
func NewOperation[T proto.Message](value T, typeName string, opType OpType, fieldMasks []string, nullPaths []string, opts *structpb.Struct) *Operation {
	return &Operation{
		Message:    value,
		TypeName:   typeName,
		OpType:     store.OpType(opType),
		FieldMasks: fieldMasks,
		NullPaths:  nullPaths,
		Opts:       opts,
	}
}

type Entry struct {
	*store.OplogEntry
}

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
