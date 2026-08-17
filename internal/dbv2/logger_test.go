package dbv2

// §9 — Logger.
//
// Every test drives the slog bridge through captureLogs and asserts on the JSON
// records, because the contract these tests protect is what an operator's log
// pipeline sees: the message constants, the attribute keys, and exactly one
// record per statement.

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// logRecord is one decoded slog JSON record.
type logRecord struct {
	Level   string  `json:"level"`
	Msg     string  `json:"msg"`
	SQL     string  `json:"sql"`
	Rows    int64   `json:"rows"`
	Elapsed int64   `json:"elapsed_ms"`
	Error   string  `json:"error"`
	Slow    int64   `json:"slow_threshold_ms"`
	Request string  `json:"request_id"`
	Extra   float64 `json:"-"`
}

// decodeRecords parses every JSON line the buffer holds.
func decodeRecords(t *testing.T, buf *bytes.Buffer) []logRecord {
	t.Helper()

	var out []logRecord
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec logRecord
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "decoding %q", line)
		out = append(out, rec)
	}
	return out
}

// requireOneRecord asserts that exactly one record was emitted and returns it.
func requireOneRecord(t *testing.T, buf *bytes.Buffer) logRecord {
	t.Helper()

	recs := decodeRecords(t, buf)
	require.Len(t, recs, 1, "expected exactly one record, got %d:\n%s", len(recs), buf.String())
	return recs[0]
}

// traceFn builds the callback GORM hands to Trace.
func traceFn(sql string, rows int64) func() (string, int64) {
	return func() (string, int64) { return sql, rows }
}

// 9.1 — defaults to Warn; WithDebug raises it to Info.
func TestNewGORMLogger_Defaults(t *testing.T) {
	l := newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, false)
	require.NotNil(t, l)

	gl, ok := l.(*gormLogger)
	require.True(t, ok)
	require.Equal(t, gormlogger.Warn, gl.level)
	require.Equal(t, DefaultSlowQueryThreshold, gl.slowThreshold)
	require.False(t, gl.debug)

	debug, ok := newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, true).(*gormLogger)
	require.True(t, ok)
	require.Equal(t, gormlogger.Info, debug.level)
	require.True(t, debug.debug)
}

// 9.2 — LogMode returns a copy and leaves the receiver's level unchanged. GORM
// derives a session logger this way, so mutating the receiver would leak one
// session's verbosity everywhere.
func TestGORMLogger_LogMode_ReturnsCopy(t *testing.T) {
	base := newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, false).(*gormLogger)

	derived, ok := base.LogMode(gormlogger.Info).(*gormLogger)
	require.True(t, ok)

	require.NotSame(t, base, derived)
	require.Equal(t, gormlogger.Info, derived.level)
	require.Equal(t, gormlogger.Warn, base.level, "the receiver's level must be unchanged")
}

// 9.3 — a slow statement emits exactly one Warn record with the SQL, the elapsed
// duration and the rows-affected count.
func TestGORMLogger_Trace_SlowQuery_LogsWarn(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug)
	l := newGORMLogger(slog.Default(), 10*time.Millisecond, false)

	l.Trace(context.Background(), time.Now().Add(-50*time.Millisecond),
		traceFn("SELECT 1", 3), nil)

	rec := requireOneRecord(t, buf)
	require.Equal(t, "WARN", rec.Level)
	require.Equal(t, LogMsgSlowQuery, rec.Msg)
	require.Equal(t, "SELECT 1", rec.SQL)
	require.Equal(t, int64(3), rec.Rows)
	require.GreaterOrEqual(t, rec.Elapsed, int64(50))
	require.Equal(t, int64(10), rec.Slow)
}

// 9.4 — a failing statement emits exactly one Error record with the error text,
// even when it was fast.
func TestGORMLogger_Trace_Error_LogsError(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug)
	l := newGORMLogger(slog.Default(), time.Hour, false)

	l.Trace(context.Background(), time.Now(), traceFn("INSERT INTO users", 0),
		&vetError{msg: "boom"})

	rec := requireOneRecord(t, buf)
	require.Equal(t, "ERROR", rec.Level)
	require.Equal(t, LogMsgQueryError, rec.Msg)
	require.Equal(t, "INSERT INTO users", rec.SQL)
	require.Equal(t, "boom", rec.Error)
}

// 9.5 — a fast successful statement emits exactly one Debug record.
func TestGORMLogger_Trace_Normal_LogsDebug(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug)
	l := newGORMLogger(slog.Default(), time.Hour, false)

	l.Trace(context.Background(), time.Now(), traceFn("SELECT 1", 1), nil)

	rec := requireOneRecord(t, buf)
	require.Equal(t, "DEBUG", rec.Level)
	require.Equal(t, LogMsgQuery, rec.Msg)
	require.Equal(t, "SELECT 1", rec.SQL)
	require.Equal(t, int64(1), rec.Rows)
}

// 9.6 — a slow *and* failing statement produces one record, not two: the error
// classification wins.
func TestGORMLogger_Trace_SlowAndError_LogsErrorOnly(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug)
	l := newGORMLogger(slog.Default(), time.Millisecond, false)

	l.Trace(context.Background(), time.Now().Add(-time.Second),
		traceFn("UPDATE users SET name = ?", 0), &vetError{msg: "boom"})

	rec := requireOneRecord(t, buf)
	require.Equal(t, "ERROR", rec.Level)
	require.Equal(t, LogMsgQueryError, rec.Msg)
}

// requestIDKey is the context key carrying the attribute 9.7 follows.
type requestIDKey struct{}

// ctxAttrHandler copies a request id off the context onto every record. It stands
// in for the production handler that does the same for tracing attributes.
type ctxAttrHandler struct{ slog.Handler }

func (h ctxAttrHandler) Handle(ctx context.Context, r slog.Record) error {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

// 9.7 — attributes carried on the context reach the emitted record, which is the
// reason Trace takes a ctx at all.
func TestGORMLogger_Trace_PropagatesContextAttrs(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(ctxAttrHandler{
		Handler: slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}),
	})

	l := newGORMLogger(logger, time.Hour, false)
	ctx := context.WithValue(context.Background(), requestIDKey{}, "req_42")

	l.Trace(ctx, time.Now(), traceFn("SELECT 1", 1), nil)

	rec := requireOneRecord(t, &buf)
	require.Equal(t, "req_42", rec.Request)
}

// 9.8 — Trace never panics. It runs on the statement path, where a logging
// failure must not become a query failure.
func TestGORMLogger_Trace_NeverPanics(t *testing.T) {
	captureLogs(t, slog.LevelDebug)
	l := newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, false)

	tests := []struct {
		name  string
		begin time.Time
		fc    func() (string, int64)
		err   error
	}{
		{"nil fc", time.Now(), nil, nil},
		{"empty sql", time.Now(), traceFn("", 0), nil},
		{"zero begin", time.Time{}, traceFn("SELECT 1", 0), nil},
		{"zero begin and nil fc", time.Time{}, nil, &vetError{msg: "boom"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				l.Trace(context.Background(), tc.begin, tc.fc, tc.err)
			})
		})
	}
}

// 9.9 — Info, Warn and Error each forward to the matching slog level with the
// message intact.
func TestGORMLogger_InfoWarnError_Emit(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name  string
		level string
		emit  func(l gormlogger.Interface)
	}{
		{"Info", "INFO", func(l gormlogger.Interface) { l.Info(ctx, "info message") }},
		{"Warn", "WARN", func(l gormlogger.Interface) { l.Warn(ctx, "warn message") }},
		{"Error", "ERROR", func(l gormlogger.Interface) { l.Error(ctx, "error message") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureLogs(t, slog.LevelDebug)
			// Info is gated by the GORM level, so the logger must be at Info for
			// all three to be emitted.
			l := newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, true)

			tc.emit(l)

			rec := requireOneRecord(t, buf)
			require.Equal(t, tc.level, rec.Level)
			require.Equal(t, strings.ToLower(tc.name)+" message", rec.Msg)
		})
	}

	// The printf-style form GORM also uses must not corrupt the message.
	buf := captureLogs(t, slog.LevelDebug)
	newGORMLogger(slog.Default(), DefaultSlowQueryThreshold, true).Warn(ctx, "replicas: %d", 3)
	require.Equal(t, "replicas: 3", requireOneRecord(t, buf).Msg)
}

// 9.10 — with WithDebug the statement text is present in the output; without it
// a normal statement is not emitted above Debug level.
func TestGORMLogger_Debug_LogsStatementText(t *testing.T) {
	buf := captureLogs(t, slog.LevelDebug)
	newGORMLogger(slog.Default(), time.Hour, true).
		Trace(context.Background(), time.Now(), traceFn("SELECT count(*) FROM users", 1), nil)

	rec := requireOneRecord(t, buf)
	require.Equal(t, "SELECT count(*) FROM users", rec.SQL)

	// Above Debug level, the same statement produces nothing at all.
	quiet := captureLogs(t, slog.LevelInfo)
	newGORMLogger(slog.Default(), time.Hour, false).
		Trace(context.Background(), time.Now(), traceFn("SELECT count(*) FROM users", 1), nil)
	require.Empty(t, decodeRecords(t, quiet))
}

// 9.11 — a query issued through a DB built by New produces a record, proving the
// logger is wired into the GORM config rather than merely constructed.
func TestNew_InstallsLogger(t *testing.T) {
	ctx := context.Background()
	buf := captureLogs(t, slog.LevelDebug)

	// The default logger is resolved at option-resolution time, so capture must be
	// installed before New runs.
	db, err := Open(ctx, DBNameSQLite, t.TempDir()+"/logger.db", WithDebug())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	require.NoError(t, db.Escape(ctx, func(g *gorm.DB, _ ...Option) error {
		return g.Exec("SELECT 1").Error
	}))

	recs := decodeRecords(t, buf)
	require.NotEmpty(t, recs, "New must install the slog-backed GORM logger")

	found := false
	for _, r := range recs {
		if r.Msg == LogMsgQuery || r.Msg == LogMsgSlowQuery || r.Msg == LogMsgQueryError {
			found = true
			break
		}
	}
	require.True(t, found, "no statement record emitted:\n%s", buf.String())
}
