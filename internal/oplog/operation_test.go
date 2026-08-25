package oplog

// §17 of testcases.md — the audit value types of specification §7.4.1–7.4.2.
//
// This package is pure: no database, no GORM, and no context beyond the one
// internal/errors requires. Every test here is value-in / value-out.
//
// The property under test throughout is fidelity: a recorded argument must
// replay as the same value it was bound with, and anything the layer cannot
// record faithfully must be refused rather than approximated. Asserting only
// "no error" would miss exactly that, so the round-trip cases assert the
// returned Go value's type and value.

import (
	"context"
	"database/sql/driver"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/agile-crypto/citius-server/gen/go/server/store"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// invalidType has no proto representation: it is neither a proto.Message nor a
// driver.Valuer, and satisfies only `any`.
type invalidType struct{ name string }

// valuerType implements driver.Valuer. The layer deliberately does not call it —
// recording it would mean executing caller code at audit time — so it must be
// refused like any other unsupported type.
type valuerType struct{ v string }

func (t valuerType) Value() (driver.Value, error) { return t.v, nil }

// codeOf extracts the Code an *errors.Error carries, failing the test when the
// error is not one.
func codeOf(t *testing.T, err error) errors.Code {
	t.Helper()

	var e *errors.Error
	require.True(t, errors.As(err, &e), "expected an *errors.Error, got %T: %v", err, err)
	return e.Code
}

// ---------------------------------------------------------------------------
// 17.1 — MarshalArg / UnmarshalArg round trip
// ---------------------------------------------------------------------------

// supportedArgs is the driver.Value space, shared by 17.1.1 and 17.1.2. `want`
// is the value UnmarshalArg must return, which is the *widened* value: every
// signed kind returns int64, every unsigned kind uint64, both float kinds
// float64.
var supportedArgs = []struct {
	name     string
	arg      any
	want     any
	wantCase any // the expected oneof case, by type
}{
	{"nil", nil, nil, &store.QueryArg_NullValue{}},
	{"bool", true, true, &store.QueryArg_BoolValue{}},
	{"int", int(-7), int64(-7), &store.QueryArg_IntValue{}},
	{"int8", int8(-8), int64(-8), &store.QueryArg_IntValue{}},
	{"int16", int16(-16), int64(-16), &store.QueryArg_IntValue{}},
	{"int32", int32(-32), int64(-32), &store.QueryArg_IntValue{}},
	{"int64", int64(-64), int64(-64), &store.QueryArg_IntValue{}},
	{"uint", uint(7), uint64(7), &store.QueryArg_UintValue{}},
	{"uint8", uint8(8), uint64(8), &store.QueryArg_UintValue{}},
	{"uint16", uint16(16), uint64(16), &store.QueryArg_UintValue{}},
	{"uint32", uint32(32), uint64(32), &store.QueryArg_UintValue{}},
	{"uint64", uint64(64), uint64(64), &store.QueryArg_UintValue{}},
	{"float32", float32(0.5), float64(0.5), &store.QueryArg_DoubleValue{}},
	{"float64", float64(1.25), float64(1.25), &store.QueryArg_DoubleValue{}},
	{"string", "hello", "hello", &store.QueryArg_StringValue{}},
	{"bytes", []byte{1, 2, 3}, []byte{1, 2, 3}, &store.QueryArg_BytesValue{}},
}

// 17.1.1 — the whole driver.Value space round-trips, with the widening asserted
// explicitly so a change that silently narrows one kind is caught.
func TestMarshalArg_RoundTripsSupportedTypes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range supportedArgs {
		t.Run(tc.name, func(t *testing.T) {
			a, err := MarshalArg(ctx, tc.arg)
			require.NoError(t, err)
			require.NotNil(t, a)

			got, err := UnmarshalArg(ctx, a)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	// time.Time is asserted separately: it compares by instant, not by ==.
	t.Run("time", func(t *testing.T) {
		want := time.Date(2026, 8, 24, 10, 30, 0, 123456789, time.UTC)
		a, err := MarshalArg(ctx, want)
		require.NoError(t, err)

		got, err := UnmarshalArg(ctx, a)
		require.NoError(t, err)
		gotTime, ok := got.(time.Time)
		require.True(t, ok, "expected time.Time, got %T", got)
		require.True(t, want.Equal(gotTime), "want %v, got %v", want, gotTime)
	})
}

// 17.1.2 — the oneof case chosen is the expected one. Distinct from 17.1.1: a
// uint8 routed to int_value would still round-trip through a lenient decoder,
// so this is what pins the wire encoding.
func TestMarshalArg_SelectsExpectedOneofCase(t *testing.T) {
	ctx := context.Background()
	for _, tc := range supportedArgs {
		t.Run(tc.name, func(t *testing.T) {
			a, err := MarshalArg(ctx, tc.arg)
			require.NoError(t, err)
			require.IsType(t, tc.wantCase, a.GetValue())
		})
	}

	t.Run("time", func(t *testing.T) {
		a, err := MarshalArg(ctx, time.Now())
		require.NoError(t, err)
		require.IsType(t, &store.QueryArg_TimeValue{}, a.GetValue())
	})

	t.Run("slice", func(t *testing.T) {
		a, err := MarshalArg(ctx, []int{1, 2})
		require.NoError(t, err)
		require.IsType(t, &store.QueryArg_ListValue{}, a.GetValue())
	})
}

// 17.1.3 — the case that justifies uint_value existing separately from
// int_value. A collapse to a single signed case fails here and nowhere else.
func TestMarshalArg_UintAboveMaxInt64(t *testing.T) {
	ctx := context.Background()
	const want = uint64(math.MaxUint64)

	a, err := MarshalArg(ctx, want)
	require.NoError(t, err)
	require.IsType(t, &store.QueryArg_UintValue{}, a.GetValue())

	got, err := UnmarshalArg(ctx, a)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// 17.1.4 — an untyped nil produces the null_value case, not an unset oneof.
func TestMarshalArg_NilYieldsNullValue(t *testing.T) {
	ctx := context.Background()

	a, err := MarshalArg(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, a.GetValue(), "oneof must be set, not left unset")
	require.IsType(t, &store.QueryArg_NullValue{}, a.GetValue())
	require.True(t, a.GetNullValue())

	got, err := UnmarshalArg(ctx, a)
	require.NoError(t, err)
	require.Nil(t, got)
}

// 17.1.5 — []byte records as bytes_value, not as a list of per-byte elements.
// The []byte case must precede the reflect-based slice branch; this holds it
// there.
func TestMarshalArg_BytesNotTreatedAsSlice(t *testing.T) {
	ctx := context.Background()

	a, err := MarshalArg(ctx, []byte("payload"))
	require.NoError(t, err)
	require.IsType(t, &store.QueryArg_BytesValue{}, a.GetValue())
	require.Nil(t, a.GetListValue())

	got, err := UnmarshalArg(ctx, a)
	require.NoError(t, err)
	require.Equal(t, []byte("payload"), got)
}

// 17.1.6 — the instant is preserved; the location is not. timestamppb
// normalizes to UTC, so the comparison is by instant.
func TestMarshalArg_TimePreservesInstant(t *testing.T) {
	ctx := context.Background()
	want := time.Date(2026, 8, 24, 10, 30, 0, 123456789, time.FixedZone("CEST", 2*60*60))

	a, err := MarshalArg(ctx, want)
	require.NoError(t, err)

	got, err := UnmarshalArg(ctx, a)
	require.NoError(t, err)
	gotTime, ok := got.(time.Time)
	require.True(t, ok, "expected time.Time, got %T", got)

	require.True(t, want.Equal(gotTime), "instant not preserved: want %v, got %v", want, gotTime)
	require.Equal(t, want.UnixNano(), gotTime.UnixNano(), "nanosecond precision lost")
}

// 17.1.7 — a slice records as a list, one element per item, in order. The
// nesting is what keeps the recorded arguments aligned with the placeholders of
// the recorded clause.
func TestMarshalArg_SliceRecordsAsList(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		arg  any
		want []any
	}{
		{"strings", []string{"a", "b", "c"}, []any{"a", "b", "c"}},
		{"int64s", []int64{1, 2}, []any{int64(1), int64(2)}},
		{"array", [3]int{7, 8, 9}, []any{int64(7), int64(8), int64(9)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := MarshalArg(ctx, tc.arg)
			require.NoError(t, err)
			require.IsType(t, &store.QueryArg_ListValue{}, a.GetValue())
			require.Len(t, a.GetListValue().GetArgs(), len(tc.want))

			got, err := UnmarshalArg(ctx, a)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// 17.1.8 — nesting is preserved, and an empty slice is a list with no elements
// rather than an error or a null.
func TestMarshalArg_NestedAndEmptySlices(t *testing.T) {
	ctx := context.Background()

	t.Run("nested", func(t *testing.T) {
		a, err := MarshalArg(ctx, [][]int{{1, 2}, {3}})
		require.NoError(t, err)

		got, err := UnmarshalArg(ctx, a)
		require.NoError(t, err)
		require.Equal(t, []any{
			[]any{int64(1), int64(2)},
			[]any{int64(3)},
		}, got)
	})

	t.Run("empty", func(t *testing.T) {
		a, err := MarshalArg(ctx, []string{})
		require.NoError(t, err)
		require.IsType(t, &store.QueryArg_ListValue{}, a.GetValue())
		require.Empty(t, a.GetListValue().GetArgs())

		got, err := UnmarshalArg(ctx, a)
		require.NoError(t, err)
		require.NotNil(t, got, "an empty list must not decode to nil")
		require.Equal(t, []any{}, got)
	})
}

// 17.1.9 — a heterogeneous slice records element-wise, each with its own case.
func TestMarshalArg_MixedSlice(t *testing.T) {
	ctx := context.Background()

	a, err := MarshalArg(ctx, []any{int64(1), "a", nil})
	require.NoError(t, err)

	elems := a.GetListValue().GetArgs()
	require.Len(t, elems, 3)
	require.IsType(t, &store.QueryArg_IntValue{}, elems[0].GetValue())
	require.IsType(t, &store.QueryArg_StringValue{}, elems[1].GetValue())
	require.IsType(t, &store.QueryArg_NullValue{}, elems[2].GetValue())

	got, err := UnmarshalArg(ctx, a)
	require.NoError(t, err)
	require.Equal(t, []any{int64(1), "a", nil}, got)
}

// 17.1.10 — values with no proto representation are refused, not approximated.
func TestMarshalArg_UnsupportedType_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		arg  any
	}{
		{"struct", invalidType{name: "x"}},
		{"pointer to struct", &invalidType{name: "x"}},
		{"map", map[string]string{"k": "v"}},
		{"chan", make(chan int)},
		{"func", func() {}},
		{"complex", complex128(1 + 2i)},
		// Looks bindable, and recording it would require executing caller code
		// at audit time. Refused like any other unsupported type.
		{"driver.Valuer", valuerType{v: "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := MarshalArg(ctx, tc.arg)
			require.Nil(t, a)
			require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))
		})
	}
}

// 17.1.11 — an unsupported *element* fails the whole argument, and the Op chain
// shows the recursion rather than being flattened to a single frame.
func TestMarshalArg_UnsupportedElement_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	a, err := MarshalArg(ctx, []invalidType{{name: "x"}})
	require.Nil(t, a)
	require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))

	var e *errors.Error
	require.True(t, errors.As(err, &e))
	require.Equal(t, errors.Op("oplog.MarshalArg"), e.Op)
	require.NotNil(t, e.Wrapped, "the outer frame must wrap the element's error")

	var inner *errors.Error
	require.True(t, errors.As(e.Wrapped, &inner), "inner error is not an *errors.Error")
	require.Equal(t, errors.Op("oplog.MarshalArg"), inner.Op)
}

// 17.1.12 — a nil argument is a caller mistake, and must not panic.
func TestUnmarshalArg_Nil_InvalidArgument(t *testing.T) {
	got, err := UnmarshalArg(context.Background(), nil)
	require.Nil(t, got)
	require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))
}

// 17.1.13 — an unset oneof is the shape a truncated or forward-version payload
// decodes to. A stored argument that will not decode is an integrity event, not
// a caller mistake.
func TestUnmarshalArg_UnsetCase_DataLoss(t *testing.T) {
	got, err := UnmarshalArg(context.Background(), &store.QueryArg{})
	require.Nil(t, got)
	require.Equal(t, errors.CodeDataLoss, codeOf(t, err))
}

// ---------------------------------------------------------------------------
// 17.2 — NewWhereClause
// ---------------------------------------------------------------------------

// 17.2.1 — one argument of every supported type, recorded in order.
func TestNewWhereClause_AllSupportedArgs(t *testing.T) {
	ctx := context.Background()

	args := make([]any, 0, len(supportedArgs)+2)
	for _, tc := range supportedArgs {
		args = append(args, tc.arg)
	}
	args = append(args, time.Now(), []string{"a", "b"})

	wc, err := NewWhereClause(ctx, "whatever = ?", args...)
	require.NoError(t, err)
	require.Len(t, wc.GetArgs(), len(args))

	for i, tc := range supportedArgs {
		require.IsType(t, tc.wantCase, wc.GetArgs()[i].GetValue(), "argument %d (%s)", i, tc.name)
	}
}

// 17.2.2 — the clause is stored byte-for-byte; the layer neither rewrites nor
// normalizes it.
func TestNewWhereClause_PreservesClauseVerbatim(t *testing.T) {
	ctx := context.Background()
	const clause = "  name = ?   AND  active = ?  -- trailing"

	wc, err := NewWhereClause(ctx, clause, "n", true)
	require.NoError(t, err)
	require.Equal(t, clause, wc.GetClause())
}

// 17.2.3 — end-to-end fidelity: every recorded argument decodes back to what
// was bound.
func TestNewWhereClause_ArgsRoundTrip(t *testing.T) {
	ctx := context.Background()

	in := []any{nil, true, int64(-5), uint64(math.MaxUint64), 1.5, "s", []byte{9}, []string{"a", "b"}}
	want := []any{nil, true, int64(-5), uint64(math.MaxUint64), 1.5, "s", []byte{9}, []any{"a", "b"}}

	wc, err := NewWhereClause(ctx, "x = ?", in...)
	require.NoError(t, err)
	require.Len(t, wc.GetArgs(), len(in))

	for i, a := range wc.GetArgs() {
		got, err := UnmarshalArg(ctx, a)
		require.NoError(t, err)
		require.Equal(t, want[i], got, "argument %d", i)
	}
}

// 17.2.4 — a clause with no placeholders yields an empty, non-nil Args.
func TestNewWhereClause_NoArgs(t *testing.T) {
	ctx := context.Background()

	wc, err := NewWhereClause(ctx, "active = true")
	require.NoError(t, err)
	require.Equal(t, "active = true", wc.GetClause())
	require.NotNil(t, wc.Args)
	require.Empty(t, wc.GetArgs())
}

// 17.2.5 — a slice argument records as ONE argument holding a list, keeping the
// recorded shape aligned with the single placeholder in the clause.
func TestNewWhereClause_SliceArg_OnePlaceholder(t *testing.T) {
	ctx := context.Background()

	wc, err := NewWhereClause(ctx, "id IN ?", []string{"a", "b", "c"})
	require.NoError(t, err)
	require.Len(t, wc.GetArgs(), 1, "a slice must not be flattened into N arguments")

	list := wc.GetArgs()[0].GetListValue()
	require.NotNil(t, list)
	require.Len(t, list.GetArgs(), 3)
}

// 17.2.6 — one bad argument fails the whole clause. A partially recorded
// predicate would be worse than none.
func TestNewWhereClause_UnsupportedArg_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	wc, err := NewWhereClause(ctx, "a = ? AND b = ? AND c = ?", "ok", invalidType{name: "x"}, 42)
	require.Nil(t, wc)
	require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))
}

// ---------------------------------------------------------------------------
// 17.3 — NewOperation
// ---------------------------------------------------------------------------

// testMessage is an arbitrary proto message standing in for a stored model.
func testMessage() *store.Metadata {
	return &store.Metadata{Key: "actor", Value: "usr_123"}
}

// 17.3.1 — every field is set as passed, and the value round-trips.
func TestNewOperation_SetsAllFields(t *testing.T) {
	ctx := context.Background()

	for _, opType := range []OpType{OpCreate, OpUpdate, OpDelete} {
		t.Run(store.OpType(opType).String(), func(t *testing.T) {
			value := testMessage()
			masks := []string{"name", "email"}
			nulls := []string{"role_id"}

			got, err := NewOperation(ctx, value, "users", opType, masks, nulls, nil)
			require.NoError(t, err)

			require.Equal(t, store.OpType(opType), got.GetOpType())
			require.Equal(t, "users", got.GetTypeName())
			require.Equal(t, masks, got.GetFieldMaskPaths())
			require.Equal(t, nulls, got.GetSetToNullPaths())

			var decoded store.Metadata
			require.NoError(t, proto.Unmarshal(got.GetValue(), &decoded))
			require.True(t, proto.Equal(value, &decoded), "value did not round-trip")
		})
	}
}

// 17.3.2 — the DeleteWhere shape: the predicate is the only description of what
// was removed, so it must survive unchanged.
func TestNewOperation_WithOptions_WhereClause(t *testing.T) {
	ctx := context.Background()

	wc, err := NewWhereClause(ctx, "role_id = ? AND active = ?", "rol_1", false)
	require.NoError(t, err)

	got, err := NewOperation(ctx, nil, "users", OpDelete, nil, nil,
		&store.OperationOptions{Where: wc})
	require.NoError(t, err)

	gotWhere := got.GetOptions().GetWhere()
	require.NotNil(t, gotWhere)
	require.Equal(t, "role_id = ? AND active = ?", gotWhere.GetClause())
	require.Len(t, gotWhere.GetArgs(), 2)

	first, err := UnmarshalArg(ctx, gotWhere.GetArgs()[0])
	require.NoError(t, err)
	require.Equal(t, "rol_1", first)

	second, err := UnmarshalArg(ctx, gotWhere.GetArgs()[1])
	require.NoError(t, err)
	require.Equal(t, false, second)
}

// 17.3.3 — an ON CONFLICT DO UPDATE is retained in full: it turns an insert
// into an update, so replay needs all three fields.
func TestNewOperation_WithOptions_OnConflict(t *testing.T) {
	ctx := context.Background()

	oc := &store.OnConflict{
		Columns:       []string{"email"},
		Action:        store.ConflictAction_CONFLICT_ACTION_DO_UPDATE,
		UpdateColumns: []string{"name", "update_time"},
	}

	got, err := NewOperation(ctx, testMessage(), "users", OpCreate, nil, nil,
		&store.OperationOptions{OnConflict: oc})
	require.NoError(t, err)

	gotOC := got.GetOptions().GetOnConflict()
	require.NotNil(t, gotOC)
	require.Equal(t, []string{"email"}, gotOC.GetColumns())
	require.Equal(t, store.ConflictAction_CONFLICT_ACTION_DO_UPDATE, gotOC.GetAction())
	require.Equal(t, []string{"name", "update_time"}, gotOC.GetUpdateColumns())
}

// 17.3.4 — "no recorded option" is representable and is not an error.
func TestNewOperation_NilOptions(t *testing.T) {
	ctx := context.Background()

	got, err := NewOperation(ctx, testMessage(), "users", OpCreate, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, got.GetOptions())
}

// 17.3.5 — a nil value is the predicate-delete case: no single value to record.
func TestNewOperation_NilValue(t *testing.T) {
	ctx := context.Background()

	got, err := NewOperation(ctx, nil, "users", OpDelete, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, got.GetValue())
}

// 17.3.6 — value is typed `any` (matching Writer), so the proto requirement is
// a runtime check. A value with no proto representation is refused rather than
// recorded as an empty payload, which would look complete and replay as a
// no-op.
func TestNewOperation_ValueWithoutProtoRepresentation_InvalidArgument(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name  string
		value any
	}{
		{"struct", invalidType{name: "x"}},
		{"pointer to struct", &invalidType{name: "x"}},
		{"map", map[string]string{"k": "v"}},
		{"string", "not a message"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewOperation(ctx, tc.value, "users", OpCreate, nil, nil, nil)
			require.Nil(t, got)
			require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))
		})
	}
}

// 17.3.7 — nil and empty mask slices are recorded as-is, and do not become
// non-nil empty slices that a later hash would treat as distinct.
func TestNewOperation_EmptyFieldMasksAndNullPaths(t *testing.T) {
	ctx := context.Background()

	t.Run("nil", func(t *testing.T) {
		got, err := NewOperation(ctx, testMessage(), "users", OpUpdate, nil, nil, nil)
		require.NoError(t, err)
		require.Nil(t, got.GetFieldMaskPaths())
		require.Nil(t, got.GetSetToNullPaths())
	})

	t.Run("empty", func(t *testing.T) {
		got, err := NewOperation(ctx, testMessage(), "users", OpUpdate, []string{}, []string{}, nil)
		require.NoError(t, err)
		require.Empty(t, got.GetFieldMaskPaths())
		require.Empty(t, got.GetSetToNullPaths())
	})
}

// 17.3.8 — a typed nil is a non-nil interface, so it slips past the value == nil
// guard and reaches the marshal path. It records an empty payload without
// error; this pins the case the nil check does not catch.
func TestNewOperation_TypedNilMessage(t *testing.T) {
	ctx := context.Background()

	var typedNil *store.Metadata
	got, err := NewOperation(ctx, typedNil, "users", OpDelete, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, got.GetValue())
}

// ---------------------------------------------------------------------------
// 17.4 — MarshalOperations / UnmarshalOperations
// ---------------------------------------------------------------------------

// mustOperation builds an Operation or fails the test.
func mustOperation(t *testing.T, value any, typeName string, opType OpType, masks, nulls []string, opts *store.OperationOptions) *Operation {
	t.Helper()

	o, err := NewOperation(context.Background(), value, typeName, opType, masks, nulls, opts)
	require.NoError(t, err)
	return o
}

// requireOperationsEqual asserts that two sequences hold equal operations in the
// same order.
func requireOperationsEqual(t *testing.T, want, got []*Operation) {
	t.Helper()

	require.Len(t, got, len(want))
	for i := range want {
		require.True(t, proto.Equal(want[i].Operation, got[i].Operation),
			"operation %d differs:\nwant %v\ngot  %v", i, want[i].Operation, got[i].Operation)
	}
}

// 17.4.1 — a mixed sequence survives the round trip intact.
func TestMarshalOperations_RoundTrip(t *testing.T) {
	ctx := context.Background()

	want := []*Operation{
		mustOperation(t, testMessage(), "users", OpCreate, nil, nil, nil),
		mustOperation(t, testMessage(), "roles", OpUpdate, []string{"name"}, []string{"role_id"}, nil),
		mustOperation(t, testMessage(), "sessions", OpDelete, nil, nil, nil),
	}

	payload, err := MarshalOperations(ctx, want)
	require.NoError(t, err)
	require.NotEmpty(t, payload)

	got, err := UnmarshalOperations(ctx, payload)
	require.NoError(t, err)
	requireOperationsEqual(t, want, got)

	// Field-by-field, so a wholesale proto.Equal false positive cannot hide a
	// dropped field.
	require.Equal(t, store.OpType_OP_TYPE_UPDATE, got[1].GetOpType())
	require.Equal(t, "roles", got[1].GetTypeName())
	require.Equal(t, []string{"name"}, got[1].GetFieldMaskPaths())
	require.Equal(t, []string{"role_id"}, got[1].GetSetToNullPaths())
}

// 17.4.2 — order carries the execution order, so it is the boundary's
// load-bearing property. The sequence is long enough that a reversal or a sort
// could not coincide with the expected result.
func TestMarshalOperations_PreservesOrder(t *testing.T) {
	ctx := context.Background()

	names := []string{"t3", "t1", "t9", "t2", "t7", "t0", "t5"}
	want := make([]*Operation, 0, len(names))
	for _, n := range names {
		want = append(want, mustOperation(t, testMessage(), n, OpCreate, nil, nil, nil))
	}

	payload, err := MarshalOperations(ctx, want)
	require.NoError(t, err)

	got, err := UnmarshalOperations(ctx, payload)
	require.NoError(t, err)
	require.Len(t, got, len(names))

	gotNames := make([]string, 0, len(got))
	for _, o := range got {
		gotNames = append(gotNames, o.GetTypeName())
	}
	require.Equal(t, names, gotNames)
}

// 17.4.3 — the nested option messages are what a shallow copy would lose.
func TestMarshalOperations_PreservesOptions(t *testing.T) {
	ctx := context.Background()

	wc, err := NewWhereClause(ctx, "role_id = ? AND active = ?", "rol_1", false)
	require.NoError(t, err)

	want := []*Operation{
		mustOperation(t, nil, "users", OpDelete, nil, nil,
			&store.OperationOptions{Where: wc}),
		mustOperation(t, testMessage(), "users", OpCreate, nil, nil,
			&store.OperationOptions{OnConflict: &store.OnConflict{
				Columns:       []string{"email"},
				Action:        store.ConflictAction_CONFLICT_ACTION_DO_UPDATE,
				UpdateColumns: []string{"name"},
			}}),
	}

	payload, err := MarshalOperations(ctx, want)
	require.NoError(t, err)

	got, err := UnmarshalOperations(ctx, payload)
	require.NoError(t, err)
	requireOperationsEqual(t, want, got)

	gotWhere := got[0].GetOptions().GetWhere()
	require.Equal(t, "role_id = ? AND active = ?", gotWhere.GetClause())
	require.Len(t, gotWhere.GetArgs(), 2)

	first, err := UnmarshalArg(ctx, gotWhere.GetArgs()[0])
	require.NoError(t, err)
	require.Equal(t, "rol_1", first)

	gotOC := got[1].GetOptions().GetOnConflict()
	require.Equal(t, []string{"email"}, gotOC.GetColumns())
	require.Equal(t, store.ConflictAction_CONFLICT_ACTION_DO_UPDATE, gotOC.GetAction())
	require.Equal(t, []string{"name"}, gotOC.GetUpdateColumns())
}

// 17.4.4 — the one-operation case, which is what WithOplog produces.
func TestMarshalOperations_SingleOperation(t *testing.T) {
	ctx := context.Background()

	want := []*Operation{mustOperation(t, testMessage(), "users", OpCreate, nil, nil, nil)}

	payload, err := MarshalOperations(ctx, want)
	require.NoError(t, err)

	got, err := UnmarshalOperations(ctx, payload)
	require.NoError(t, err)
	requireOperationsEqual(t, want, got)
}

// 17.4.5 — an entry with no operations is representable, not an error.
func TestMarshalOperations_EmptyAndNil(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		ops  []*Operation
	}{
		{"nil", nil},
		{"empty", []*Operation{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := MarshalOperations(ctx, tc.ops)
			require.NoError(t, err)
			require.Empty(t, payload)

			got, err := UnmarshalOperations(ctx, payload)
			require.NoError(t, err)
			require.NotNil(t, got, "an empty payload must not decode to nil")
			require.Empty(t, got)
		})
	}
}

// 17.4.6 — a nil element is refused, not skipped and not a panic. Skipping it
// would drop a mutation from the audit record while reporting success.
func TestMarshalOperations_NilElement_InvalidArgument(t *testing.T) {
	ctx := context.Background()
	valid := mustOperation(t, testMessage(), "users", OpCreate, nil, nil, nil)

	cases := []struct {
		name string
		ops  []*Operation
	}{
		{"nil pointer", []*Operation{valid, nil}},
		{"nil embedded message", []*Operation{valid, {}}},
		{"only a nil element", []*Operation{nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := MarshalOperations(ctx, tc.ops)
			require.Nil(t, payload)
			require.Equal(t, errors.CodeInvalidArgument, codeOf(t, err))
		})
	}
}

// 17.4.7 — a payload that will not parse is an integrity event.
func TestUnmarshalOperations_Garbage_DataLoss(t *testing.T) {
	ctx := context.Background()

	got, err := UnmarshalOperations(ctx, []byte{0xff, 0xff, 0xff, 0xff, 0xff})
	require.Nil(t, got)
	require.Equal(t, errors.CodeDataLoss, codeOf(t, err))
}

// 17.4.8 — the inverse of 17.4.5: the shape a legitimately empty entry produces.
func TestUnmarshalOperations_EmptyPayload(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		payload []byte
	}{
		{"nil", nil},
		{"zero length", []byte{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := UnmarshalOperations(ctx, tc.payload)
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Empty(t, got)
		})
	}
}

// 17.4.9 — the operation's own Value is opaque bytes to this boundary and must
// pass through untouched.
func TestMarshalOperations_DecodedValueRoundTrips(t *testing.T) {
	ctx := context.Background()

	value := testMessage()
	payload, err := MarshalOperations(ctx, []*Operation{
		mustOperation(t, value, "users", OpCreate, nil, nil, nil),
	})
	require.NoError(t, err)

	got, err := UnmarshalOperations(ctx, payload)
	require.NoError(t, err)
	require.Len(t, got, 1)

	var decoded store.Metadata
	require.NoError(t, proto.Unmarshal(got[0].GetValue(), &decoded))
	require.True(t, proto.Equal(value, &decoded), "nested value did not survive")
}
