package dbv2

// §1 — Compile-time contracts.
//
// These are assertions the compiler makes; they exist so a regression is a build
// failure with an explanatory name rather than a puzzling error at a call site.

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// 1.1 — *DB satisfies ReadWriter.
func TestDBSatisfiesReadWriter(t *testing.T) {
	var rw ReadWriter = (*DB)(nil)
	require.Implements(t, (*ReadWriter)(nil), rw)
}

// 1.2 — *SwapSafeDB satisfies ReadWriter.
func TestSwapSafeDBSatisfiesReadWriter(t *testing.T) {
	var rw ReadWriter = (*SwapSafeDB)(nil)
	require.Implements(t, (*ReadWriter)(nil), rw)
}

// gormDBType is the type the seam must never expose.
var gormDBType = reflect.TypeOf((*gorm.DB)(nil))

// mentionsGORM reports whether t is, or structurally contains, *gorm.DB. The walk
// is recursive because a leak can hide inside a slice, a map value or a callback
// parameter as easily as in a top-level argument.
//
//nolint:gocognit
func mentionsGORM(t reflect.Type, seen map[reflect.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true

	if t == gormDBType || t == gormDBType.Elem() {
		return true
	}

	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
		return mentionsGORM(t.Elem(), seen)
	case reflect.Map:
		return mentionsGORM(t.Key(), seen) || mentionsGORM(t.Elem(), seen)
	case reflect.Func:
		for i := 0; i < t.NumIn(); i++ {
			if mentionsGORM(t.In(i), seen) {
				return true
			}
		}
		for i := 0; i < t.NumOut(); i++ {
			if mentionsGORM(t.Out(i), seen) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if mentionsGORM(t.Field(i).Type, seen) {
				return true
			}
		}
	default:
		return false
	}
	return false
}

// requireNoGORMInSignatures walks every method of an interface type.
func requireNoGORMInSignatures(t *testing.T, iface reflect.Type) {
	t.Helper()

	require.Positive(t, iface.NumMethod(), "%s declares no method", iface.Name())
	for i := 0; i < iface.NumMethod(); i++ {
		m := iface.Method(i)
		ft := m.Type
		for j := 0; j < ft.NumIn(); j++ {
			require.False(t, mentionsGORM(ft.In(j), map[reflect.Type]bool{}),
				"%s.%s: parameter %d mentions *gorm.DB", iface.Name(), m.Name, j)
		}
		for j := 0; j < ft.NumOut(); j++ {
			require.False(t, mentionsGORM(ft.Out(j), map[reflect.Type]bool{}),
				"%s.%s: result %d mentions *gorm.DB", iface.Name(), m.Name, j)
		}
	}
}

// 1.3 — no Reader signature mentions *gorm.DB.
func TestReaderHasNoGORMInSignatures(t *testing.T) {
	requireNoGORMInSignatures(t, reflect.TypeOf((*Reader)(nil)).Elem())
}

// 1.4 — no Writer signature mentions *gorm.DB. Escape is deliberately not part of
// either interface, which is why it may.
func TestWriterHasNoGORMInSignatures(t *testing.T) {
	requireNoGORMInSignatures(t, reflect.TypeOf((*Writer)(nil)).Elem())

	_, hasEscape := reflect.TypeOf((*Writer)(nil)).Elem().MethodByName("Escape")
	require.False(t, hasEscape, "Escape must not be part of Writer")
}

// userRepository is a repository written against the interfaces alone. It is the
// subject of 1.5: if it ever needed a type assertion to *DB, the interface would
// be wrong.
type userRepository struct {
	rw ReadWriter
}

// CreateUser is deliberately shaped like a real repository method: it opens a
// transaction, reads and writes through the handles the handler receives, and
// never inspects their dynamic type.
func (r *userRepository) CreateUser(ctx context.Context, u *User) (*User, error) {
	var out *User
	err := r.rw.DoTx(ctx, func(ctx context.Context, rd Reader, w Writer) error {
		if err := w.Create(ctx, u); err != nil {
			return err
		}
		var found User
		if err := rd.LookupByID(ctx, &found, u.PublicId); err != nil {
			return err
		}
		out = &found
		return nil
	})
	return out, err
}

// 1.5 — a mock ReadWriter is sufficient to unit-test a repository.
func TestMockReadWriterIsSufficientForARepository(t *testing.T) {
	ctx := context.Background()

	m := &mockReadWriter{
		LookupByIDFn: func(_ context.Context, dest any, id string, _ options) error {
			u, ok := dest.(*User)
			require.True(t, ok, "dest must be a *User")
			*u = *newUser("Alice", "admin")
			u.PublicId = id
			return nil
		},
	}
	repo := &userRepository{rw: m}

	got, err := repo.CreateUser(ctx, newUser("Alice", "admin"))
	require.NoError(t, err)
	require.NotNil(t, got)

	methods := []string{}
	for _, c := range m.Calls {
		methods = append(methods, c.Method)
	}
	require.Equal(t, []string{"DoTx", "Create", "LookupByID"}, methods)
}

// 1.6 — TxHandler's signature is func(context.Context, Reader, Writer) error.
func TestTxHandlerReceivesReaderAndWriter(t *testing.T) {
	// The assignment is the compile-time half of the guard.
	var _ TxHandler = func(_ context.Context, _ Reader, _ Writer) error { return nil }

	ft := reflect.TypeOf(TxHandler(nil))
	require.Equal(t, reflect.Func, ft.Kind())
	require.Equal(t, 3, ft.NumIn(), "TxHandler must take exactly three parameters")
	require.Equal(t, reflect.TypeOf((*context.Context)(nil)).Elem(), ft.In(0))
	require.Equal(t, reflect.TypeOf((*Reader)(nil)).Elem(), ft.In(1))
	require.Equal(t, reflect.TypeOf((*Writer)(nil)).Elem(), ft.In(2))
	require.Equal(t, 1, ft.NumOut())
	require.Equal(t, reflect.TypeOf((*error)(nil)).Elem(), ft.Out(0))
}
