package dbv2

import (
	"context"
	"fmt"
	"testing"

	testhelper "github.com/agile-crypto/citius-server/internal/dbv2/test"
	"github.com/stretchr/testify/require"
)

func TestOpen_SQLite(t *testing.T) {
	tc := []struct {
		name string
		dsn  string
	}{
		{
			name: "without options",
			dsn:  t.TempDir() + "/test.db",
		},
	}

	for _, c := range tc {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			db, err := Open(ctx, DBNameSQLite, c.dsn)
			require.NoError(t, err)
			defer db.Close()
		})
	}
}

func TestLookupByID(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	defer db.Close()
	users, _ := mustCreateSampleUsersWithRoles(t, gormDb)
	var user User
	err := db.LookupByID(ctx, &user, users[0].PublicId)
	require.NoError(t, err)
	require.Equal(t, user.Email, users[0].Email)
}

func TestLookupByID_UintID(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	err := gormDb.AutoMigrate(&testhelper.Metadata{})
	require.NoError(t, err)
	defer db.Close()
	md := &testhelper.Metadata{
		Key:   "test_key",
		Value: "test_value",
	}
	session := gormDb.WithContext(ctx)
	tx := session.Create(md)
	require.NoError(t, tx.Error)
	var md0 testhelper.Metadata
	tx = tx.Where("id = ?", md.Id).Find(&md0)
	require.NoError(t, tx.Error)
	require.Equal(t, md.Key, md0.Key)
	require.Equal(t, md.Value, md0.Value)
	var md1 testhelper.Metadata
	err = db.LookupByID(ctx, &md1, fmt.Sprintf("%d", md.Id))
	require.NoError(t, err)
	require.Equal(t, md.Key, md1.Key)
	require.Equal(t, md.Value, md1.Value)
}

func Test_Now(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)
	defer db.Close()
	var i string
	tx := db.underlying.Raw("select current_timestamp", nil).Scan(&i)
	require.NoError(t, tx.Error)
	t.Logf("Now: %v", i)
	now0, err := db.Now(ctx)
	require.NoError(t, err)
	t.Logf("Now: %v", now0)
}

func Test_Query_Double_Where(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	defer db.Close()
	_, roles := mustCreateSampleUsersWithRoles(t, gormDb)
	var userRole *Role
	for _, role := range roles {
		if role.Name == "user" {
			userRole = role
			break
		}
	}
	var users0 []User
	where0 := "email = ?"
	err := db.FindWhere(ctx, &users0, "role_id = ?", []any{userRole.PublicId})
	require.NoError(t, err)
	t.Logf("N users: %v", len(users0))
	err = db.FindWhere(ctx, &users0, "role_id = ?", []any{userRole.PublicId}, WithWhereClause(where0, "Charlie@example.com"))
	require.NoError(t, err)
	t.Logf("N users: %v", len(users0))
}
