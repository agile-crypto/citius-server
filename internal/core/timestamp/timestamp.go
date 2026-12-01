// Package timestamp provides the time type of persisted store messages.
//
// [Timestamp] is generated from proto/server/timestamp/timestamp.proto: a message
// wrapping google.protobuf.Timestamp, so the store messages keep a standard
// protobuf encoding for the Vault KV storage backend. This file adds what GORM
// needs to store it in a native time column on PostgreSQL and SQLite:
//
//   - [Timestamp.Value] and [Timestamp.Scan] (driver.Valuer, sql.Scanner);
//   - [Timestamp.GormDataType], which reports a time type, so that GORM's
//     autoCreateTime and autoUpdateTime tags stamp the field;
//   - [Timestamp.GormDBDataType], the column type per dialect.
//
// Values are stored in UTC, truncated to the microsecond: the precision of a
// PostgreSQL timestamptz. Truncating on write, on both dialects, makes the value
// read back equal to the value written, whichever dialect stores it.
//
// A nil *Timestamp, or one whose inner timestamp is nil, is stored as NULL, and
// NULL is read back as a nil field.
package timestamp

import (
	"context"
	"database/sql/driver"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// Precision is the resolution values are stored at, on every dialect.
const Precision = time.Microsecond

// sqliteLayouts are the text forms mattn/go-sqlite3 may return for a time column
// when it does not parse the value itself.
var sqliteLayouts = []string{
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02T15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05",
}

// New returns a Timestamp for t, in UTC and truncated to [Precision], so the
// value held in memory equals the value stored.
func New(t time.Time) *Timestamp {
	return &Timestamp{Timestamp: timestamppb.New(normalize(t))}
}

// Now returns a Timestamp for the current time, as [New] does.
func Now() *Timestamp {
	return New(time.Now())
}

// AsTime returns the time in UTC. A nil Timestamp, or one with no inner
// timestamp, returns the zero time.
func (ts *Timestamp) AsTime() time.Time {
	if ts == nil || ts.GetTimestamp() == nil {
		return time.Time{}
	}
	return ts.GetTimestamp().AsTime()
}

// IsZero reports whether ts holds no time.
func (ts *Timestamp) IsZero() bool {
	return ts == nil || ts.GetTimestamp() == nil
}

// Value implements driver.Valuer. It returns nil (NULL) for a nil Timestamp, and
// otherwise the time in UTC, truncated to [Precision].
func (ts *Timestamp) Value() (driver.Value, error) {
	if ts.IsZero() {
		return nil, nil
	}
	if err := ts.GetTimestamp().CheckValid(); err != nil {
		return nil, errors.Wrap(context.Background(), "timestamp.(Timestamp).Value", err,
			errors.WithCode(errors.CodeInvalidArgument), errors.WithMessage("invalid timestamp"))
	}
	return normalize(ts.GetTimestamp().AsTime()), nil
}

// Scan implements sql.Scanner. It accepts a time.Time (PostgreSQL, and SQLite
// for a recognised time column) or the text form SQLite stores, and rejects
// anything else with CodeDataLoss rather than leaving the field silently unset:
// a stored value that does not read back as a time is a data-integrity event.
// Scanning NULL clears the inner timestamp; GORM leaves a pointer field nil
// instead.
func (ts *Timestamp) Scan(value any) error {
	switch v := value.(type) {
	case nil:
		ts.Timestamp = nil
		return nil
	case time.Time:
		ts.Timestamp = timestamppb.New(normalize(v))
		return nil
	case string:
		return ts.scanText(v)
	case []byte:
		return ts.scanText(string(v))
	default:
		return errors.New(context.Background(), "timestamp.(Timestamp).Scan", errors.CodeDataLoss,
			"cannot scan %T as a timestamp", value)
	}
}

func (ts *Timestamp) scanText(s string) error {
	for _, layout := range sqliteLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			ts.Timestamp = timestamppb.New(normalize(t))
			return nil
		}
	}
	return errors.New(context.Background(), "timestamp.(Timestamp).Scan", errors.CodeDataLoss,
		"cannot parse %q as a timestamp", s)
}

// GormDataType reports a time type. Besides the column type, it is what makes
// GORM treat the field as a time for autoCreateTime and autoUpdateTime: GORM
// stamps the field by passing a time.Time to [Timestamp.Scan].
func (*Timestamp) GormDataType() string {
	return string(schema.Time)
}

// GormDBDataType returns the column type for the active dialect: timestamptz on
// PostgreSQL, so the column keeps its time-zone meaning; datetime on SQLite, a
// declared type the driver reads back as a time.
func (*Timestamp) GormDBDataType(db *gorm.DB, _ *schema.Field) string {
	switch db.Name() {
	case "postgres":
		return "timestamptz"
	case "sqlite":
		return "datetime"
	default:
		return ""
	}
}

func normalize(t time.Time) time.Time {
	return t.UTC().Truncate(Precision)
}

var (
	_ driver.Valuer                = (*Timestamp)(nil)
	_ schema.GormDataTypeInterface = (*Timestamp)(nil)
)
