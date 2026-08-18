package dbv2

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"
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

	// LogMsgRollbackFailed is logged at Error when a transaction rollback itself
	// fails, which leaves the connection in an indeterminate state. GORM's
	// Transaction discards that error, so this log line is the only place it
	// surfaces.
	LogMsgRollbackFailed = "transaction rollback failed"
)

// Attribute keys used by [gormLogger]. Constants for the same reason as the
// messages: a dashboard that groups by them must not break on a typo.
const (
	logAttrSQL       = "sql"
	logAttrRows      = "rows"
	logAttrElapsedMS = "elapsed_ms"
	logAttrError     = "error"
	logAttrThreshold = "slow_threshold_ms"
)

// newGORMLogger returns a GORM logger that routes every event to the given slog logger,,
// bridging GORM's own logging interface into the server's structured logging.
//
// Statements are classified by outcome rather than logged uniformly, because the
// three cases have different operational value: a slow statement is the signal
// for contention and gray failure and must be visible in production; a failed
// statement is an error; a successful fast statement is debug-only noise.
//
//	err != nil              → l.logger.ErrorContext (LogMsgQueryError)
//	elapsed > slowThreshold → l.logger.WarnContext  (LogMsgSlowQuery)
//	otherwise               → l.logger.DebugContext (LogMsgQuery)
//
// The order is a precedence, not a sequence: a statement that is both slow and
// failing produces exactly one record, the error one, because the failure is the
// more actionable fact.
//
// Passing ctx through to slog is what lets request-scoped attributes reach the
// statement log lines.
//
// debug raises the base level so that statement text is emitted for every query,
// as requested by [WithDebug].
func newGORMLogger(logger *slog.Logger, slowThreshold time.Duration, debug bool) gormlogger.Interface {
	level := gormlogger.Warn
	if debug {
		level = gormlogger.Info
	}
	return &gormLogger{logger: logger, slowThreshold: slowThreshold, level: level, debug: debug}
}

// gormLogger implements gormlogger.Interface on top of log/l.logger.
type gormLogger struct {
	logger *slog.Logger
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
	clone := *l
	clone.level = level
	return &clone
}

// Info forwards a GORM informational message to slog at Info level.
func (l *gormLogger) Info(ctx context.Context, msg string, data ...any) {
	if l.level < gormlogger.Info {
		return
	}
	l.logger.InfoContext(ctx, formatGORMMessage(msg, data))
}

// Warn forwards a GORM warning to slog at Warn level.
func (l *gormLogger) Warn(ctx context.Context, msg string, data ...any) {
	if l.level < gormlogger.Warn {
		return
	}
	l.logger.WarnContext(ctx, formatGORMMessage(msg, data))
}

// Error forwards a GORM error message to slog at Error level.
func (l *gormLogger) Error(ctx context.Context, msg string, data ...any) {
	if l.level < gormlogger.Error {
		return
	}
	l.logger.ErrorContext(ctx, formatGORMMessage(msg, data))
}

// formatGORMMessage applies GORM's printf-style arguments, if any.
//
// The guard matters: GORM passes messages that legitimately contain a percent
// sign, and Sprintf on a format string with no arguments would corrupt them into
// "%!x(MISSING)" noise.
func formatGORMMessage(msg string, data []any) string {
	if len(data) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, data...)
}

// Trace is called by GORM after every statement completes. It computes the
// elapsed time from begin, obtains the SQL and rows-affected count from fc, and
// emits exactly one slog record per statement, classified as documented on
// [newGORMLogger].
//
// It must never panic and never return an error: it runs on the statement path,
// where a logging failure must not become a query failure. Hence the nil guards —
// GORM is the only caller today, but a logger that can take down a query is a
// worse bug than a missing log line.
func (l *gormLogger) Trace(ctx context.Context, begin time.Time, fc func() (sql string, rowsAffected int64), err error) {
	if l.level <= gormlogger.Silent {
		return
	}

	elapsed := time.Since(begin)

	var (
		sql  string
		rows int64
	)
	if fc != nil {
		sql, rows = fc()
	}

	attrs := []any{
		logAttrSQL, sql,
		logAttrRows, rows,
		logAttrElapsedMS, elapsed.Milliseconds(),
	}

	switch {
	// A record-not-found is an expected outcome of "does this exist?", not a
	// failure: logging every one at Error would drown the records that matter.
	// It still reaches the Debug branch below, so nothing is lost.
	case err != nil && !stderrors.Is(err, gorm.ErrRecordNotFound):
		l.logger.ErrorContext(ctx, LogMsgQueryError, append(attrs, logAttrError, err.Error())...)

	case l.slowThreshold > 0 && elapsed > l.slowThreshold:
		l.logger.WarnContext(ctx, LogMsgSlowQuery,
			append(attrs, logAttrThreshold, l.slowThreshold.Milliseconds())...)

	default:
		if err != nil {
			attrs = append(attrs, logAttrError, err.Error())
		}
		l.logger.DebugContext(ctx, LogMsgQuery, attrs...)
	}
}
