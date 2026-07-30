package dbv2

import (
	"context"
	"time"

	gormlogger "gorm.io/gorm/logger"
)

// Log messages emitted by [gormLogger]. They are constants because logging
// pipelines and alerts match on them.
const (
	// LogMsgSlowQuery is logged at Warn when a statement exceeds the configured
	// slow-query threshold.
	LogMsgSlowQuery = "slow query"

	// LogMsgQueryError is logged at Error when a statement fails.
	LogMsgQueryError = "query error"

	// LogMsgQuery is logged at Debug for a successful statement.
	LogMsgQuery = "query"
)

// newGORMLogger returns a GORM logger that routes every event to log/slog,
// bridging GORM's own logging interface into the server's structured logging.
//
// Statements are classified by outcome rather than logged uniformly, because the
// three cases have different operational value: a slow statement is the signal
// for contention and gray failure and must be visible in production; a failed
// statement is an error; a successful fast statement is debug-only noise.
//
//	elapsed > slowThreshold → slog.WarnContext  (LogMsgSlowQuery)
//	err != nil              → slog.ErrorContext (LogMsgQueryError)
//	otherwise               → slog.DebugContext (LogMsgQuery)
//
// Passing ctx through to slog is what lets request-scoped attributes reach the
// statement log lines.
//
// debug raises the base level so that statement text is emitted for every query,
// as requested by [WithDebug].
func newGORMLogger(slowThreshold time.Duration, debug bool) gormlogger.Interface {
	level := gormlogger.Warn
	if debug {
		level = gormlogger.Info
	}
	return &gormLogger{slowThreshold: slowThreshold, level: level, debug: debug}
}

// gormLogger implements gormlogger.Interface on top of log/slog.
type gormLogger struct {
	// slowThreshold is the duration above which a statement is logged at Warn.
	slowThreshold time.Duration

	// level is the GORM log level this instance reports for.
	level gormlogger.LogLevel

	// debug mirrors [WithDebug]: statement text is logged for every query.
	debug bool
}

var _ gormlogger.Interface = (*gormLogger)(nil)

// LogMode returns a copy of the logger set to level, leaving the receiver
// untouched. GORM calls it to derive a session logger, so mutating the receiver
// would leak one session's verbosity into every other.
func (l *gormLogger) LogMode(level gormlogger.LogLevel) gormlogger.Interface {
	return nil // phase 0: not implemented
}

// Info forwards a GORM informational message to slog at Info level.
func (l *gormLogger) Info(ctx context.Context, msg string, data ...any) {
	// phase 0: not implemented
}

// Warn forwards a GORM warning to slog at Warn level.
func (l *gormLogger) Warn(ctx context.Context, msg string, data ...any) {
	// phase 0: not implemented
}

// Error forwards a GORM error message to slog at Error level.
func (l *gormLogger) Error(ctx context.Context, msg string, data ...any) {
	// phase 0: not implemented
}

// Trace is called by GORM after every statement completes. It computes the
// elapsed time from begin, obtains the SQL and rows-affected count from fc, and
// emits exactly one slog record per statement, classified as documented on
// [newGORMLogger].
//
// It must never panic and never return an error: it runs on the statement path,
// where a logging failure must not become a query failure.
func (l *gormLogger) Trace(ctx context.Context, begin time.Time, fc func() (sql string, rowsAffected int64), err error) {
	// phase 0: not implemented
}
