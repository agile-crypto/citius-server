package dbv2

import (
	"database/sql"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestNameGORMDialector(t *testing.T) {
	dialector := postgres.New(postgres.Config{
		DSN: "hello",
	})
	t.Log(dialector.Name())

	file := "test.db"
	fileDsn := "file:" + file + "?cache=shared&mode=rwc"
	db, err := sql.Open("sqlite3", fileDsn)

	require.NoError(t, err)
	t.Cleanup(func() {
		_ = db.Close()
		os.Remove(file)
	})
	dialector = sqlite.New(sqlite.Config{
		DriverName: "sqlite3",
		DSN:        fileDsn,
		Conn:       db,
	})
	gormDb, err := gorm.Open(dialector, &gorm.Config{})
	require.NoError(t, err)
	t.Log(gormDb.Dialector.Name())
}
