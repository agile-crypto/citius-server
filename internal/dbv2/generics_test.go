package dbv2

// §16 — Generic helpers.
//
// The helpers contribute no behaviour of their own: they exist for compile-time
// type safety over the any-typed interface methods. So the tests come in two
// kinds — behavioural ones against a real database, and forwarding ones against
// the mock, which is the only way to see that an option actually reached the
// underlying call rather than being silently dropped.

import (
	"context"
	stderrors "errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/errors"
)

// 16.1 — LookupBy returns *User with the expected fields and no type assertion
// at the call site.
func TestLookupBy_ReturnsTypedResult(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	got, err := LookupBy[User](ctx, db, users[0].PublicId)

	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, users[0].PublicId, got.PublicId)
	require.Equal(t, users[0].Email, got.Email)
}

// 16.2 — a not-found lookup returns a nil pointer, never a zero-valued struct a
// caller might mistake for a row.
func TestLookupBy_NotFound(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	got, err := LookupBy[User](ctx, db, core.NewID("usr_"))

	require.Error(t, err)
	require.Nil(t, got)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
}

// 16.3 — WithTableName reaches the underlying method.
func TestLookupBy_ForwardsOptions(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{}

	_, err := LookupBy[User](ctx, m, "usr_1", WithTableName(shadowTableName))

	require.NoError(t, err)
	call := m.lastCall()
	require.Equal(t, "LookupByID", call.Method)
	require.Equal(t, "usr_1", call.ID)
	require.Equal(t, shadowTableName, call.Opts.withTableName)
}

// 16.5
func TestFindWhere_ReturnsTypedSlice(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	_, roles := mustCreateSampleUsersWithRoles(t, g)

	var userRole *Role
	for _, r := range roles {
		if r.Name == "user" {
			userRole = r
		}
	}
	require.NotNil(t, userRole)

	got, err := FindWhere[User](ctx, db, "role_id = ?", []any{userRole.PublicId})

	require.NoError(t, err)
	require.Len(t, got, 2)

	names := map[string]bool{}
	for _, u := range got {
		names[u.Name] = true
	}
	require.Equal(t, map[string]bool{"Bob": true, "Charlie": true}, names)
}

// 16.6 — an empty result is an empty non-nil slice and a nil error, so a caller
// ranging over the result never has to distinguish "no rows" from "no slice".
func TestFindWhere_EmptySlice(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateSampleUsersWithRoles(t, g)

	got, err := FindWhere[User](ctx, db, "name = ?", []any{"Nobody"})

	require.NoError(t, err)
	require.NotNil(t, got)
	require.Empty(t, got)
}

// 16.8
func TestCreate_Generic(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	require.NoError(t, Create(ctx, db, u))

	require.Equal(t, u.Email, requireUserRow(t, g, u.PublicId).Email)
}

// 16.9 — WithOnConflict reaches the underlying Writer.Create.
func TestCreate_Generic_ForwardsOptions(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{}

	oc := OnConflict{
		Columns:       []string{"public_id"},
		Action:        ConflictDoUpdate,
		UpdateColumns: []string{"email"},
	}
	require.NoError(t, Create(ctx, m, newUser("Alice", "admin"), WithOnConflict(oc)))

	call := m.lastCall()
	require.Equal(t, "Create", call.Method)
	require.NotNil(t, call.Opts.withOnConflict)
	require.Equal(t, []string{"public_id"}, call.Opts.withOnConflict.Columns)
	require.Equal(t, ConflictDoUpdate, call.Opts.withOnConflict.Action)
	require.Equal(t, []string{"email"}, call.Opts.withOnConflict.UpdateColumns)
}

// 16.10 — Update forwards WithVersion and surfaces IsStaleVersion.
func TestUpdate_Generic(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	u := users[0]
	observed := u.Version
	u.Email = "generic@example.com"

	require.NoError(t, Update(ctx, db, u, WithFieldMasks("email"), WithVersion(&observed)))
	require.Equal(t, "generic@example.com", requireUserRow(t, g, u.PublicId).Email)

	stale := observed // the row now holds observed+1
	err := Update(ctx, db, u, WithFieldMasks("email"), WithVersion(&stale))
	require.Error(t, err)
	require.True(t, errors.IsStaleVersion(err), "want stale version, got %v", err)
}

// 16.11 — WithFieldMasks reaches the underlying Writer.Update.
func TestUpdate_Generic_ForwardsOptions(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{}

	require.NoError(t, Update(ctx, m, newUser("Alice", "admin"), WithFieldMasks("email", "active")))

	call := m.lastCall()
	require.Equal(t, "Update", call.Method)
	require.Equal(t, []string{"email", "active"}, call.Opts.withFieldMasks)
}

// 16.12
func TestDelete_Generic(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, _ := mustCreateSampleUsersWithRoles(t, g)

	require.NoError(t, Delete(ctx, db, users[0]))

	requireUserRowGone(t, g, users[0].PublicId)

	got, err := LookupBy[User](ctx, db, users[0].PublicId)
	require.Error(t, err)
	require.Nil(t, got)
	require.True(t, errors.IsNotFound(err), "want not found, got %v", err)
}

// 16.13 — WithVersion reaches the underlying Writer.Delete.
func TestDelete_Generic_ForwardsOptions(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{}

	v := uint32(4)
	require.NoError(t, Delete(ctx, m, newUser("Alice", "admin"), WithVersion(&v)))

	call := m.lastCall()
	require.Equal(t, "Delete", call.Method)
	require.Same(t, &v, call.Opts.withVersion)
}

// 16.14 — deletes matching rows of type T, leaving others.
func TestDeleteWhere_Generic(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	users, roles := mustCreateSampleUsersWithRoles(t, g)

	var userRole *Role
	for _, r := range roles {
		if r.Name == "user" {
			userRole = r
		}
	}
	require.NotNil(t, userRole)

	require.NoError(t, DeleteWhere[User](ctx, db, "role_id = ?", []any{userRole.PublicId}))

	require.Equal(t, int64(len(users)-2), countUserRows(t, g))

	var roleCount int64
	require.NoError(t, g.Model(&Role{}).Count(&roleCount).Error)
	require.Equal(t, int64(len(roles)), roleCount, "rows of another type must stay")
}

// 16.15 — WithReturnRowsAffected reaches the underlying Writer.DeleteWhere.
func TestDeleteWhere_Generic_ForwardsOptions(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{}

	var rows int64
	require.NoError(t, DeleteWhere[User](ctx, m, "name = ?", []any{"Alice"},
		WithReturnRowsAffected(&rows)))

	call := m.lastCall()
	require.Equal(t, "DeleteWhere", call.Method)
	require.Equal(t, "name = ?", call.Where)
	require.Equal(t, []any{"Alice"}, call.Args)
	require.Same(t, &rows, call.Opts.withReturnRowsAffected)
	require.IsType(t, &User{}, call.Value, "the model is instantiated only for table resolution")
}

// 16.16 — every helper works against a mock, proving they depend only on the
// interfaces.
func TestGenerics_WorkWithMockReadWriter(t *testing.T) {
	ctx := context.Background()
	m := &mockReadWriter{
		LookupByIDFn: func(_ context.Context, dest any, id string, _ options) error {
			u := dest.(*User)
			*u = *newUser("Alice", "admin")
			u.PublicId = id
			return nil
		},
		LookupWhereFn: func(_ context.Context, dest any, _ string, _ []any, _ options) error {
			*dest.(*User) = *newUser("Bob", "admin")
			return nil
		},
		FindWhereFn: func(_ context.Context, dest any, _ string, _ []any, _ options) error {
			rows := dest.(*[]*User)
			*rows = []*User{newUser("Alice", "admin"), newUser("Bob", "admin")}
			return nil
		},
	}

	byID, err := LookupBy[User](ctx, m, "usr_1")
	require.NoError(t, err)
	require.Equal(t, "usr_1", byID.PublicId)

	byPredicate, err := LookupWhere[User](ctx, m, "name = ?", []any{"Bob"})
	require.NoError(t, err)
	require.Equal(t, "Bob", byPredicate.Name)

	many, err := FindWhere[User](ctx, m, "1 = 1", nil)
	require.NoError(t, err)
	require.Len(t, many, 2)

	require.NoError(t, Create(ctx, m, newUser("Carol", "admin")))
	require.NoError(t, Update(ctx, m, newUser("Carol", "admin")))
	require.NoError(t, Delete(ctx, m, newUser("Carol", "admin")))
	require.NoError(t, DeleteWhere[User](ctx, m, "1 = 1", nil))

	methods := []string{}
	for _, c := range m.Calls {
		methods = append(methods, c.Method)
	}
	require.Equal(t, []string{
		"LookupByID", "LookupWhere", "FindWhere",
		"Create", "Update", "Delete", "DeleteWhere",
	}, methods)
}

// 16.17 — each helper works with the handler's Reader/Writer inside DoTx.
func TestGenerics_WorkInsideTransaction(t *testing.T) {
	ctx := context.Background()
	db, g := setupDB(t)
	mustCreateDefaultRoles(t, g)

	u := newUser("Alice", "admin")
	doomed := newUser("Bob", "admin")

	require.NoError(t, db.DoTx(ctx, func(ctx context.Context, r Reader, w Writer) error {
		if err := Create(ctx, w, u); err != nil {
			return err
		}
		if err := Create(ctx, w, doomed); err != nil {
			return err
		}

		found, err := LookupBy[User](ctx, r, u.PublicId)
		if err != nil {
			return err
		}
		require.Equal(t, u.Email, found.Email)

		all, err := FindWhere[User](ctx, r, "1 = 1", nil)
		if err != nil {
			return err
		}
		require.Len(t, all, 2)

		u.Email = "in-tx@example.com"
		if err := Update(ctx, w, u, WithFieldMasks("email")); err != nil {
			return err
		}
		return Delete(ctx, w, doomed)
	}))

	require.Equal(t, "in-tx@example.com", requireUserRow(t, g, u.PublicId).Email)
	requireUserRowGone(t, g, doomed.PublicId)
}

// 16.18 — the underlying error's code and Op chain survive the wrapper
// unchanged.
func TestGenerics_PropagateWrappedErrors(t *testing.T) {
	ctx := context.Background()

	cause := stderrors.New("driver exploded")
	underlying := errors.Wrap(ctx, "dbv2.(DB).LookupByID", cause,
		errors.WithCode(errors.CodeDataLoss))
	m := &mockReadWriter{Err: underlying}

	_, err := LookupBy[User](ctx, m, "usr_1")

	require.Error(t, err)
	var e *errors.Error
	require.True(t, errors.As(err, &e))
	require.Equal(t, errors.CodeDataLoss, e.Code, "the code must not be rewritten")
	require.Equal(t, errors.Op("dbv2.(DB).LookupByID"), e.Op, "the Op chain must not gain a link")
	require.True(t, stderrors.Is(err, cause), "the cause must stay reachable")

	// The write helpers forward errors just as verbatim.
	require.Same(t, underlying, Create(ctx, m, newUser("Alice", "admin")))
	require.Same(t, underlying, Update(ctx, m, newUser("Alice", "admin")))
	require.Same(t, underlying, Delete(ctx, m, newUser("Alice", "admin")))
	require.Same(t, underlying, DeleteWhere[User](ctx, m, "1 = 1", nil))
}
