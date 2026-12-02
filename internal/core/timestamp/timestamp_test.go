package timestamp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

var paris = time.FixedZone("CET", 3600)

// ---------------------------------------------------------------------------
// Unit
// ---------------------------------------------------------------------------

func TestNew_NormalizesToUTCMicroseconds(t *testing.T) {
	in := time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris)
	got := New(in).AsTime()

	require.Equal(t, time.UTC, got.Location())
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC), got)
}

func TestValue(t *testing.T) {
	var nilTS *Timestamp
	v, err := nilTS.Value()
	require.NoError(t, err)
	require.Nil(t, v, "nil is NULL")

	v, err = (&Timestamp{}).Value()
	require.NoError(t, err)
	require.Nil(t, v, "empty wrapper is NULL")

	raw := &Timestamp{Timestamp: timestamppb.New(time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris))}
	v, err = raw.Value()
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC), v,
		"a value not built with New is still written in UTC at microsecond precision")

	_, err = (&Timestamp{Timestamp: &timestamppb.Timestamp{Seconds: 1, Nanos: -1}}).Value()
	require.Error(t, err, "an out-of-range protobuf timestamp is refused")
}

func TestScan(t *testing.T) {
	want := time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)
	for _, in := range []any{
		time.Date(2026, 1, 2, 4, 4, 5, 123456789, paris),
		"2026-01-02 03:04:05.123456+00:00",
		"2026-01-02T03:04:05.123456+00:00",
		"2026-01-02 03:04:05.123456",
		[]byte("2026-01-02 04:04:05.123456+01:00"),
	} {
		t.Run(fmt.Sprintf("%T %v", in, in), func(t *testing.T) {
			var ts Timestamp
			require.NoError(t, ts.Scan(in))
			require.Equal(t, want, ts.AsTime())
		})
	}

	var ts Timestamp
	require.NoError(t, ts.Scan(nil))
	require.True(t, ts.IsZero())

	require.Error(t, ts.Scan("not a time"), "unknown text is an error, not a silent no-op")
	require.Error(t, ts.Scan(42), "unknown types are an error")
}

func TestAsTime_Nil(t *testing.T) {
	var ts *Timestamp
	require.True(t, ts.AsTime().IsZero())
	require.True(t, ts.IsZero())
}

// The wrapper keeps a protobuf encoding: what the Vault KV backend stores.
func TestProtoRoundTrip(t *testing.T) {
	in := New(time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC))
	b, err := proto.Marshal(in)
	require.NoError(t, err)

	var out Timestamp
	require.NoError(t, proto.Unmarshal(b, &out))
	require.Equal(t, in.AsTime(), out.AsTime())
}

// GormDataType is written as a string literal so the package need not import
// GORM. This pins it to GORM's own constant, and checks that the type satisfies
// GORM's interface: a GORM upgrade that renamed the constant or changed the
// interface would otherwise stop the autoCreateTime/autoUpdateTime stamping
// silently, since GORM ignores a type that does not match.
func TestGormDataType_MatchesGORMSchema(t *testing.T) {
	var dt schema.GormDataTypeInterface = (*Timestamp)(nil)
	require.Equal(t, string(schema.Time), dt.GormDataType())
}

// The package must not link GORM or database/sql: store messages embed this
// type, and the Vault plugin must not link GORM through them. Only
// database/sql/driver (interfaces) is allowed.
func TestDependencies_NoGORM(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	require.NoError(t, err)
	for _, dep := range strings.Fields(string(out)) {
		require.False(t, strings.HasPrefix(dep, "gorm.io/"), "links %s", dep)
		require.NotEqual(t, "database/sql", dep, "links database/sql")
	}
}

// ---------------------------------------------------------------------------
// GORM, on both dialects
// ---------------------------------------------------------------------------

type row struct {
	PublicID    string     `gorm:"column:public_id;primaryKey"`
	Name        string     `gorm:"not null"`
	CreateTime  *Timestamp `gorm:"not null;autoCreateTime"`
	UpdateTime  *Timestamp `gorm:"not null;autoUpdateTime"`
	DestroyTime *Timestamp
}

func (row) TableName() string { return "core_timestamp_rows" }

func openDB(t *testing.T, dialect string) *gorm.DB {
	t.Helper()
	var d gorm.Dialector
	switch dialect {
	case "sqlite":
		d = sqlite.Open(filepath.Join(t.TempDir(), "ts.db"))
	case "postgres":
		if os.Getenv("POSTGRES") != "1" {
			t.Skip("POSTGRES is not 1: skipping PostgreSQL integration test")
		}
		d = postgres.Open(fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
			env("PGHOST", "localhost"), env("PGPORT", "5433"), env("PGUSER", "citius"),
			env("PGPASSWORD", "citius"), env("PGDATABASE", "citius_test")))
	}
	g, err := gorm.Open(d, &gorm.Config{
		Logger:  logger.Discard,
		NowFunc: func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)
	_ = g.Migrator().DropTable(&row{})
	require.NoError(t, g.AutoMigrate(&row{}))
	t.Cleanup(func() { _ = g.Migrator().DropTable(&row{}) })
	return g
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func take(t *testing.T, g *gorm.DB, id string) row {
	t.Helper()
	var r row
	require.NoError(t, g.Take(&r, "public_id = ?", id).Error)
	return r
}

func TestGORM(t *testing.T) {
	for _, dialect := range []string{"sqlite", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			g := openDB(t, dialect)

			t.Run("column type", func(t *testing.T) {
				var colType string
				if dialect == "postgres" {
					g.Raw(`SELECT data_type FROM information_schema.columns
						WHERE table_name = 'core_timestamp_rows' AND column_name = 'create_time'`).Scan(&colType)
					require.Equal(t, "timestamp with time zone", colType)
				} else {
					g.Raw(`SELECT type FROM pragma_table_info('core_timestamp_rows') WHERE name = 'create_time'`).Scan(&colType)
					require.Equal(t, "datetime", colType)
				}
			})

			t.Run("autoCreateTime stamps both times on insert", func(t *testing.T) {
				r := &row{PublicID: "create", Name: "a"}
				require.NoError(t, g.Create(r).Error)
				require.False(t, r.CreateTime.IsZero())
				require.Equal(t, r.CreateTime.AsTime(), r.UpdateTime.AsTime())

				got := take(t, g, "create")
				require.Equal(t, r.CreateTime.AsTime(), got.CreateTime.AsTime(),
					"the value in memory equals the value read back")
				require.Nil(t, got.DestroyTime, "NULL reads back as nil")
			})

			t.Run("an explicit value is kept", func(t *testing.T) {
				explicit := New(time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC))
				require.NoError(t, g.Create(&row{PublicID: "explicit", Name: "b", CreateTime: explicit}).Error)
				require.Equal(t, explicit.AsTime(), take(t, g, "explicit").CreateTime.AsTime())
			})

			t.Run("autoUpdateTime on a map update leaves create_time alone", func(t *testing.T) {
				require.NoError(t, g.Create(&row{PublicID: "map", Name: "c"}).Error)
				before := take(t, g, "map")
				time.Sleep(2 * time.Millisecond)

				require.NoError(t, g.Model(&row{PublicID: "map"}).Updates(map[string]any{"name": "c2"}).Error)
				after := take(t, g, "map")
				require.True(t, after.UpdateTime.AsTime().After(before.UpdateTime.AsTime()))
				require.Equal(t, before.CreateTime.AsTime(), after.CreateTime.AsTime())
			})

			t.Run("autoUpdateTime on Save", func(t *testing.T) {
				require.NoError(t, g.Create(&row{PublicID: "save", Name: "d"}).Error)
				r := take(t, g, "save")
				before := r.UpdateTime.AsTime()
				time.Sleep(2 * time.Millisecond)

				r.Name = "d2"
				require.NoError(t, g.Save(&r).Error)
				require.True(t, take(t, g, "save").UpdateTime.AsTime().After(before))
			})

			t.Run("setting and clearing a nullable time", func(t *testing.T) {
				require.NoError(t, g.Create(&row{PublicID: "null", Name: "e"}).Error)
				when := New(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))

				require.NoError(t, g.Model(&row{PublicID: "null"}).Update("destroy_time", when).Error)
				require.Equal(t, when.AsTime(), take(t, g, "null").DestroyTime.AsTime())

				require.NoError(t, g.Model(&row{PublicID: "null"}).Update("destroy_time", nil).Error)
				require.Nil(t, take(t, g, "null").DestroyTime)
			})

			t.Run("range filters with a wrapper argument", func(t *testing.T) {
				var n int64
				require.NoError(t, g.Model(&row{}).Where("public_id = ? AND create_time >= ?",
					"create", New(time.Now().Add(-time.Hour))).Count(&n).Error)
				require.Equal(t, int64(1), n)
			})
		})
	}
}
