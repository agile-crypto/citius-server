package dbv2

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	testhelper "github.com/agile-crypto/citius-server/internal/dbv2/test"
	"github.com/agile-crypto/citius-server/internal/dbv2/timestamp"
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
	require.Len(t, users0, 2)
	err = db.FindWhere(ctx, &users0, "role_id = ?", []any{userRole.PublicId}, WithWhereClause(where0, "Charlie@example.com"))
	require.NoError(t, err)
	require.Len(t, users0, 1)
	err = db.FindWhere(ctx, &users0, "role_id = ? and email = ?", []any{userRole.PublicId, "Charlie@example.com"})
	require.NoError(t, err)
	require.Len(t, users0, 1)

	slog.Debug("DEBUG")
}

func Test_Reflection(t *testing.T) {
	u := &User{}
	a := any(u)
	v := reflect.Indirect(reflect.ValueOf(a))
	t.Logf("type name: %s", v.Type().Name())
}

func Test_TX_Default_UpdateTime(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	defer db.Close()
	tx := gormDb.WithContext(ctx).Begin()
	users, _ := mustCreateSampleUsersWithRoles(t, tx)
	err := tx.Commit().Error
	require.NoError(t, err)
	for _, user := range users {
		t.Logf("User %s created at %v", user.Name, user.CreateTime)
	}
	time.Sleep(time.Second * 2)
	tx = gormDb.WithContext(ctx).Debug().Begin()
	tx0 := tx.Model(&User{}).Exec("UPDATE 'users' SET create_time = ? where name = ?", gorm.Expr("CURRENT_TIMESTAMP"), "Charlie")
	require.NoError(t, tx0.Error)
	var charlie User
	tx0 = tx.Model(&User{}).Where("name = ?", "Charlie").First(&charlie)
	require.NoError(t, tx0.Error)
	t.Logf("Charlie create time: %v", charlie.CreateTime)
	// sleep 2sec
	var s string
	tx0 = tx.Raw("select CURRENT_TIMESTAMP").Scan(&s)
	require.NoError(t, tx0.Error)
	t0, err := time.Parse("2006-01-02 15:04:05", s)
	require.NoError(t, err)
	t.Logf("now: %v", t0.Unix())
	time.Sleep(time.Second * 2)

	tx0 = tx.Raw("select CURRENT_TIMESTAMP").Scan(&s)
	require.NoError(t, tx0.Error)
	t0, err = time.Parse("2006-01-02 15:04:05", s)
	require.NoError(t, err)
	t.Logf("now: %v", t0.Unix())
	// tx = gormDb.WithContext(ctx).Debug().Model(&User{}).Where("name = ?", "Alice").Updates(map[string]interface{}{"create_time": "(select CURRENT_TIMESTAMP)"})
	tx0 = tx.Model(&User{}).Exec("UPDATE 'users' SET create_time = ? where name = ?", gorm.Expr("CURRENT_TIMESTAMP"), "Alice")
	require.NoError(t, tx0.Error)
	var alice User
	tx0 = tx.Model(&User{}).Where("name = ?", "Alice").First(&alice)
	require.NoError(t, tx0.Error)
	t.Logf("Alice create time: %v", alice.CreateTime)
	require.NoError(t, tx0.Commit().Error)
}

func Test_TX_Default_UpdateTime_Postgres(t *testing.T) {
	ctx := context.Background()
	db, gormDb := openPostgresDB(t, "postgres://citius:citius@localhost:5433/citius_test?sslmode=disable")
	defer cleanupPostgresDB(t, db)
	tx := gormDb.WithContext(ctx).Begin()
	users, _ := mustCreateSampleUsersWithRoles(t, tx)
	err := tx.Commit().Error
	require.NoError(t, err)
	for _, user := range users {
		t.Logf("User %s created at %v", user.Name, user.CreateTime)
	}
	time.Sleep(time.Second * 2)
	tx = gormDb.WithContext(ctx).Debug().Begin()
	tx0 := tx.Model(&User{}).Exec("UPDATE users SET create_time = ? where name = ?", gorm.Expr("CURRENT_TIMESTAMP"), "Charlie")
	require.NoError(t, tx0.Error)
	var charlie User
	tx0 = tx.Model(&User{}).Where("name = ?", "Charlie").First(&charlie)
	require.NoError(t, tx0.Error)
	t.Logf("Charlie create time: %v", charlie.CreateTime)
	// sleep 2sec
	var t0 time.Time
	tx0 = tx.Raw("select CURRENT_TIMESTAMP").Scan(&t0)
	require.NoError(t, tx0.Error)
	t.Logf("now: %v", t0.Unix())
	time.Sleep(time.Second * 2)

	tx0 = tx.Raw("select CURRENT_TIMESTAMP").Scan(&t0)
	require.NoError(t, tx0.Error)
	t.Logf("now: %v", t0.Unix())
	// tx = gormDb.WithContext(ctx).Debug().Model(&User{}).Where("name = ?", "Alice").Updates(map[string]interface{}{"create_time": "(select CURRENT_TIMESTAMP)"})
	tx0 = tx.Model(&User{}).Exec("UPDATE users SET create_time = ? where name = ?", gorm.Expr("CURRENT_TIMESTAMP"), "Alice")
	require.NoError(t, tx0.Error)
	var alice User
	tx0 = tx.Model(&User{}).Where("name = ?", "Alice").First(&alice)
	require.NoError(t, tx0.Error)
	t.Logf("Alice create time: %v", alice.CreateTime)
	require.NoError(t, tx0.Commit().Error)

}

func openPostgresDB(t *testing.T, dsn string) (*DB, *gorm.DB) {
	if !postgresEnabled() {
		t.Skipf("%s is not 1: skipping PostgreSQL integration test", envPostgres)
	}
	ctx := context.Background()
	db, err := Open(ctx, DBNamePostgres, dsn)
	require.NoError(t, err)
	gormDB := db.underlying

	err = gormDB.AutoMigrate(&User{}, &Role{}, &UserMetadata{})
	require.NoError(t, err)
	return db, gormDB
}

func cleanupPostgresDB(t *testing.T, db *DB) {
	gormDB := db.underlying
	tx := gormDB.Exec("DROP TABLE IF EXISTS user_metadata, metadata, users, roles")
	require.NoError(t, tx.Error)
	err := db.Close()
	require.NoError(t, err)
}

func Test_Open_Postgres(t *testing.T) {
	if !postgresEnabled() {
		t.Skipf("%s is not 1: skipping PostgreSQL integration test", envPostgres)
	}
	ctx := context.Background()
	url := "postgres://citius:citius@localhost:5433/citius_test?sslmode=disable"
	dialector := postgres.New(postgres.Config{
		DSN: url,
	})
	db, err := New(ctx, dialector)
	require.NoError(t, err)

	defer cleanupPostgresDB(t, db)

	db.Escape(ctx, func(d *gorm.DB, o ...Option) error {
		err := d.AutoMigrate(&User{}, &Role{})
		require.NoError(t, err)
		_, _ = mustCreateSampleUsersWithRoles(t, d)

		return nil
	})
}

func Test_TimeZero(t *testing.T) {
	var t0 time.Time
	t.Logf("t0: %v", t0)
	t.Logf("t0.IsZero(): %v", t0.IsZero())
}

func Test_Now_ReturnsTransactionStartDuringTransaction(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)
	defer db.Close()
	handler := func(ctx context.Context, r Reader, w Writer) error {
		now, err := w.Now(ctx)
		require.NoError(t, err)
		time.Sleep(time.Second * 2)
		now2, err := w.Now(ctx)
		require.NoError(t, err)
		require.Equal(t, now, now2)
		return nil
	}
	err := db.DoTx(ctx, handler)
	require.NoError(t, err)
}

// func Test_UpdatePayload_WithoutPrimaryKey(t *testing.T) {
// 	ctx := context.Background()
// 	db, gormDB := setupDB(t)
// 	defer db.Close()
// 	users, _ := mustCreateSampleUsersWithRoles(t, gormDB)
// 	usr := users[0]
// 	usr.Email = "modified@example.com"
// 	var rowsAffected int64
// 	db.underlying = db.underlying.Debug()
// 	err := db.Update(ctx, &User{}, WithReturnRowsAffected(&rowsAffected))
// 	require.NoError(t, err)
// 	require.Equal(t, rowsAffected, int64(1))

// 	// plain
// 	usr2 := users[2]
// 	usr2.Email = "modified2@example.com"
// 	tx := db.underlying.Model(usr2).Updates(map[string]any{"email": usr2.Email})
// 	require.NoError(t, tx.Error)
// 	require.Equal(t, tx.RowsAffected, int64(1))
// }

func Test_LookupField(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)
	defer db.Close()
	role := newRole("new_role")
	now := time.Now()
	role.CreateTime = timestamp.New(now)
	updateTime := now.Add(time.Hour * 24)
	var err error
	stmt := &gorm.Statement{DB: db.underlying}
	err = stmt.Parse(role)
	require.NoError(t, err)
	f := stmt.Schema.LookUpField("update_time")
	require.NotNil(t, f)
	f.Set(ctx, reflect.Indirect(reflect.ValueOf(role)), updateTime)

	_ = ctx
	_ = updateTime

	tx := stmt.Create(role)
	require.NoError(t, tx.Error)
	var role0 Role
	err = db.LookupByID(ctx, &role0, role.PublicId)
	require.NoError(t, err)
	require.Equal(t, role.UpdateTime, role0.UpdateTime)
	t.Logf("Create time: %v", role.CreateTime)
	t.Logf("Update time: %v", role.UpdateTime)
}

func Test_LookupField2(t *testing.T) {
	ctx := context.Background()
	db, _ := setupDB(t)
	require.NotNil(t, db.underlying.Statement)
	defer db.Close()
	role := newRole("new_role")
	now := time.Now()
	role.CreateTime = timestamp.New(now)
	updateTime := now.Add(time.Hour * 24)
	var err error
	stmt := db.underlying.Statement
	err = stmt.Parse(role)
	require.NoError(t, err)
	f := stmt.Schema.LookUpField("update_time")
	require.NotNil(t, f)
	f.Set(ctx, reflect.Indirect(reflect.ValueOf(role)), updateTime)

	_ = ctx
	_ = updateTime

	tx := stmt.Create(role)
	require.NoError(t, tx.Error)
	var role0 Role
	err = db.LookupByID(ctx, &role0, role.PublicId)
	require.NoError(t, err)
	require.Equal(t, role.UpdateTime, role0.UpdateTime)
	t.Logf("Create time: %v", role.CreateTime)
	t.Logf("Update time: %v", role.UpdateTime)
}

// func Test_MultipleUpdates(t *testing.T) {
// 	ctx := context.Background()
// 	db, gormDb := setupDB(t)
// 	defer db.Close()
// 	users, _ := mustCreateSampleUsersWithRoles(t, gormDb)
// 	for _, user := range users {
// 		user.PublicId = ""
// 		user.Email = user.Email + ".modified"
// 	}
// 	err := db.Update(ctx, users)
// 	require.NoError(t, err)
// }

func Test_ScanNoPoint(t *testing.T) {
	db, gormDb := setupDB(t)
	defer db.Close()
	_, _ = mustCreateSampleUsersWithRoles(t, gormDb)
	var users0 []User
	tx := gormDb.Where("name", "Alice").Find(&users0)
	require.NoError(t, tx.Error)
	require.Equal(t, 1, len(users0))
}

func Test_Value_AfterUpdate(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	defer db.Close()
	_, _ = mustCreateSampleUsersWithRoles(t, gormDb)
	user := newUser("UpdateTestUser", "admin")
	err := db.Create(ctx, user)
	require.NoError(t, err)
	require.NotNil(t, user.CreateTime)
	require.NotNil(t, user.UpdateTime)
	t.Logf("User before update: %v", user)
	newUser := user
	version := newUser.Version
	err = db.Update(ctx, newUser, WithVersion(&version), WithNullPaths("create_time"))
	require.NoError(t, err)
	t.Logf("User after update: %v", newUser)
	t.Logf("update_time: %v", newUser.UpdateTime)
	var user2 User
	err = db.LookupByID(ctx, &user2, user.PublicId)
	require.NoError(t, err)
	t.Logf("update_time: %v", user2.UpdateTime)
	t0 := time.Now().Add(time.Second * 200)
	t.Logf("t0: %v", t0.Unix())
	require.NotEqual(t, t0, user2.UpdateTime.AsTime())
	tx := gormDb.Model(&user2).Updates(map[string]any{"update_time": t0, "version": 3})
	require.NoError(t, tx.Error)
	if user2.UpdateTime != nil {
		t.Logf("update_time: %v", user2.UpdateTime.AsTime().Unix())
		t.Logf("version: %v", user2.Version)
	}
	require.Equal(t, t0.UTC(), user2.UpdateTime.AsTime())
}

func Test_UpdateWhere(t *testing.T) {
	ctx := context.Background()
	db, gormDb := setupDB(t)
	defer db.Close()
	_, roles := mustCreateSampleUsersWithRoles(t, gormDb)
	var role Role
	var adminRole Role
	for _, r := range roles {
		if r.Name == "user" {
			role = *r
		}
		if r.Name == "admin" {
			adminRole = *r
		}
	}
	var rowsAffected int64
	user := &User{
		User: &testhelper.User{
			RoleId: role.PublicId,
		},
	}
	err := db.Update(ctx, user, WithWhereClause("role_id = ?", adminRole.PublicId), WithReturnRowsAffected(&rowsAffected))
	require.Error(t, err)
	require.Equal(t, int64(0), rowsAffected)
}
