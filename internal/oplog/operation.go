package oplog

import (
	"context"
	"reflect"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/agile-crypto/citius-server/gen/go/server/store"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// OpType is the kind of mutation an [Operation] records.
type OpType store.OpType

const (
	OpCreate OpType = OpType(store.OpType_OP_TYPE_CREATE)
	OpUpdate OpType = OpType(store.OpType_OP_TYPE_UPDATE)
	OpDelete OpType = OpType(store.OpType_OP_TYPE_DELETE)
)

// Operation records one successful database mutation, in enough detail to replay
// it against an equivalent database and no more.
//
// It wraps the [store.Operation] proto message, which is the persisted form: the
// operations of a transaction are marshalled as a [store.Operations] queue and
// become the AEAD-wrapped payload of an [Entry].
//
// # What is recorded
//
// The value is the resource the mutation produced or removed:
//
//   - [OpCreate] — the inserted row.
//   - [OpUpdate] — the row *after* the update, so that a version column guarded
//     by a compare-and-swap is captured at its post-update value.
//   - [OpDelete] — the deleted row, keyed by its primary key; empty for a
//     predicate delete, which has no single value and is described by its
//     where clause instead.
//
// # What is deliberately not recorded
//
// Only successful mutations produce an Operation: a statement that affected no
// row — a stale version guard, an unmatched predicate, an ON CONFLICT DO NOTHING
// no-op — produces none at all. That is what lets the recorded form omit every
// option that can only *prevent* a statement from succeeding:
//
//   - The expected version of a compare-and-swap. It is a guard, and the value it
//     guards is already in the recorded value at its post-update version.
//   - The guard predicate of a primary-key Update or Delete. Those address at most
//     one row, identified by the primary key in the value; a predicate that
//     matched leaves the outcome unchanged, and one that did not produces no
//     Operation.
//
// The options that *are* recorded are the ones that change what the statement did:
// the predicate of a predicate delete, which is the only description of what was
// removed, and an ON CONFLICT DO UPDATE, which turns an insert into an update.
type Operation struct {
	*store.Operation
}

// NewOperation builds an [Operation] recording a mutation of value.
//
// value is the resource as defined above and is proto-marshalled into the
// operation. typeName is the resolved table name, after any table-name override.
// fieldMasks and nullPaths are the columns written and the columns set to NULL.
// opts carries the recorded write options and may be nil when none were in
// effect.
//
// value is typed `any` to match the write path it records — [dbv2.Writer] takes
// `any`, so the model reaching this point has not been narrowed. It must be a
// [proto.Message]: that is the only form with a defined encoding, and the audit
// payload is bytes read back long after the writing binary is gone. A value that
// is not one — an ordinary Go struct, a map — is refused here rather than
// recorded as an empty payload, which would yield an operation that looks
// complete and replays as a no-op. A nil value is the predicate-delete case and
// is recorded with an empty payload.
//
// Returns CodeInvalidArgument if value has no proto representation, and
// CodeInternal if it has one but cannot be marshalled.
//
// Available options:
//   - None.
func NewOperation(
	ctx context.Context, value any, typeName string, opType OpType, fieldMasks, nullPaths []string, opts *store.OperationOptions,
) (*Operation, error) {
	const op = "oplog.NewOperation"
	var encoded []byte
	if value != nil {
		msg, ok := value.(proto.Message)
		if !ok {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"value of type %T has no proto representation", value)
		}
		var err error
		if encoded, err = proto.Marshal(msg); err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
	}
	return &Operation{
		Operation: &store.Operation{
			OpType:         store.OpType(opType),
			TypeName:       typeName,
			Value:          encoded,
			FieldMaskPaths: fieldMasks,
			SetToNullPaths: nullPaths,
			Options:        opts,
		},
	}, nil
}

// MarshalOperations encodes the operations of one transaction into the payload
// plaintext of an [Entry].
//
// The operations are an ordered FIFO sequence, and protobuf preserves the order
// of a repeated field, so position carries the execution order on its own — no
// sequence number is recorded per operation.
//
// Returns CodeInvalidArgument if ops contains a nil element, and CodeInternal if
// encoding fails. A nil or empty slice is valid and encodes to an empty payload.
func MarshalOperations(ctx context.Context, ops []*Operation) ([]byte, error) {
	const op = "oplog.MarshalOperations"

	queue := &store.Operations{Ops: make([]*store.Operation, 0, len(ops))}
	for i, o := range ops {
		if o == nil || o.Operation == nil {
			return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
				"operation %d is nil", i)
		}
		queue.Ops = append(queue.Ops, o.Operation)
	}

	encoded, err := proto.Marshal(queue)
	if err != nil {
		return nil, errors.Wrap(ctx, op, err)
	}
	return encoded, nil
}

// UnmarshalOperations decodes a payload plaintext back into the operations it
// records, in the order they were executed.
//
// Returns CodeDataLoss if the payload does not decode: a stored payload that
// will not parse is a data-integrity event, not a caller mistake. An empty
// payload is valid and yields an empty slice.
func UnmarshalOperations(ctx context.Context, payload []byte) ([]*Operation, error) {
	const op = "oplog.UnmarshalOperations"

	var queue store.Operations
	if err := proto.Unmarshal(payload, &queue); err != nil {
		return nil, errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeDataLoss))
	}

	ops := make([]*Operation, 0, len(queue.GetOps()))
	for _, o := range queue.GetOps() {
		ops = append(ops, &Operation{Operation: o})
	}
	return ops, nil
}

// NewWhereClause records a parameterized predicate — the clause text and its
// bound arguments — for a predicate delete.
//
// Each argument is converted by [MarshalArg]; see it for the accepted value
// space.
//
// Returns CodeInvalidArgument if an argument falls outside that space; recording
// an argument the layer cannot faithfully represent would produce an operation
// that looks complete and is unreplayable.
//
// Available options:
//   - None.
func NewWhereClause(ctx context.Context, clause string, args ...any) (*store.WhereClause, error) {
	const op = "oplog.NewWhereClause"
	encoded := make([]*store.QueryArg, 0, len(args))
	for _, arg := range args {
		a, err := MarshalArg(ctx, arg)
		if err != nil {
			return nil, errors.Wrap(ctx, op, err)
		}
		encoded = append(encoded, a)
	}
	return &store.WhereClause{Clause: clause, Args: encoded}, nil
}

// MarshalArg converts one bound query argument to its recorded [store.QueryArg].
//
// The recorded value space is that of database/sql's driver.Value — the
// normalized form every argument is reduced to before it reaches the driver, and
// therefore the form GORM itself ends up passing down:
//
//	nil                    → null_value
//	bool                   → bool_value
//	int, int8 … int64      → int_value
//	uint, uint8 … uint64   → uint_value  (kept distinct, so a uint64 above
//	                                      math.MaxInt64 survives the round trip)
//	float32, float64       → double_value
//	string                 → string_value
//	[]byte                 → bytes_value
//	time.Time              → time_value
//	slice or array         → list_value, element-wise
//
// A slice is recorded as a list rather than flattened because that is the shape
// GORM expands into a parenthesized `IN (?, ?, …)` group: one placeholder in the
// clause, many values. Preserving the nesting keeps the recorded arguments
// aligned with the placeholders in the recorded clause.
//
// Returns CodeInvalidArgument for anything else — a custom driver.Valuer, an
// arbitrary struct, a map. Refusing the write is strictly better than recording
// an operation that cannot be replayed.
//
// Available options:
//   - None.
//
// The switch is intentionally exhaustive, and handle all types in the recorded
// value space. It should not be linted against cyclomatic complexity.
// If a new type is added to that space, it must be handled here.
//
//nolint:cyclop
func MarshalArg(ctx context.Context, arg any) (*store.QueryArg, error) {
	const op = "oplog.MarshalArg"

	if arg == nil {
		return &store.QueryArg{Value: &store.QueryArg_NullValue{NullValue: true}}, nil
	}
	switch v := arg.(type) {
	case time.Time:
		return &store.QueryArg{Value: &store.QueryArg_TimeValue{TimeValue: timestamppb.New(v)}}, nil
	case []byte:
		return &store.QueryArg{Value: &store.QueryArg_BytesValue{BytesValue: v}}, nil
	case bool:
		return &store.QueryArg{Value: &store.QueryArg_BoolValue{BoolValue: v}}, nil
	case string:
		return &store.QueryArg{Value: &store.QueryArg_StringValue{StringValue: v}}, nil
	case int:
		return intArg(int64(v)), nil
	case int8:
		return intArg(int64(v)), nil
	case int16:
		return intArg(int64(v)), nil
	case int32:
		return intArg(int64(v)), nil
	case int64:
		return intArg(v), nil
	case uint:
		return uintArg(uint64(v)), nil
	case uint8:
		return uintArg(uint64(v)), nil
	case uint16:
		return uintArg(uint64(v)), nil
	case uint32:
		return uintArg(uint64(v)), nil
	case uint64:
		return uintArg(v), nil
	case float32:
		return doubleArg(float64(v)), nil
	case float64:
		return doubleArg(v), nil
	}

	// A slice or array is the one composite GORM binds to a single placeholder,
	// so it is recorded as a list of the same representations. []byte is handled
	// above, as a scalar.
	if rv := reflect.ValueOf(arg); rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		elems := make([]*store.QueryArg, 0, rv.Len())
		for i := range rv.Len() {
			e, err := MarshalArg(ctx, rv.Index(i).Interface())
			if err != nil {
				return nil, errors.Wrap(ctx, op, err)
			}
			elems = append(elems, e)
		}
		return &store.QueryArg{
			Value: &store.QueryArg_ListValue{ListValue: &store.QueryArgList{Args: elems}},
		}, nil
	}

	return nil, errors.New(ctx, op, errors.CodeInvalidArgument,
		"unsupported argument type %T", arg)
}

// UnmarshalArg is the inverse of [MarshalArg], returning the Go value the
// argument was recorded as: nil, bool, int64, uint64, float64, string, []byte,
// time.Time, or a []any for a list. Binding it is replay's concern; the oplog
// package depends on no SQL type.
//
// Returns CodeInvalidArgument if a is nil, and CodeDataLoss if the recorded
// oneof case is unset or unknown — a stored argument that will not decode is a
// data-integrity event, not a caller mistake.
//
// Available options:
//   - None.
func UnmarshalArg(ctx context.Context, a *store.QueryArg) (any, error) {
	const op = "oplog.UnmarshalArg"
	if a == nil {
		return nil, errors.New(ctx, op, errors.CodeInvalidArgument, "nil argument")
	}
	switch v := a.GetValue().(type) {
	case *store.QueryArg_NullValue:
		return nil, nil
	case *store.QueryArg_BoolValue:
		return v.BoolValue, nil
	case *store.QueryArg_IntValue:
		return v.IntValue, nil
	case *store.QueryArg_UintValue:
		return v.UintValue, nil
	case *store.QueryArg_DoubleValue:
		return v.DoubleValue, nil
	case *store.QueryArg_StringValue:
		return v.StringValue, nil
	case *store.QueryArg_BytesValue:
		return v.BytesValue, nil
	case *store.QueryArg_TimeValue:
		return v.TimeValue.AsTime(), nil
	case *store.QueryArg_ListValue:
		elems := make([]any, 0, len(v.ListValue.GetArgs()))
		for _, e := range v.ListValue.GetArgs() {
			decoded, err := UnmarshalArg(ctx, e)
			if err != nil {
				return nil, errors.Wrap(ctx, op, err)
			}
			elems = append(elems, decoded)
		}
		return elems, nil
	default:
		return nil, errors.New(ctx, op, errors.CodeDataLoss,
			"unknown recorded argument case %T", v)
	}
}

func intArg(v int64) *store.QueryArg {
	return &store.QueryArg{Value: &store.QueryArg_IntValue{IntValue: v}}
}

func uintArg(v uint64) *store.QueryArg {
	return &store.QueryArg{Value: &store.QueryArg_UintValue{UintValue: v}}
}

func doubleArg(v float64) *store.QueryArg {
	return &store.QueryArg{Value: &store.QueryArg_DoubleValue{DoubleValue: v}}
}
