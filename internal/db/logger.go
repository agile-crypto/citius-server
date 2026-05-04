package db

import (
	"context"
	"time"

	gormlogger "gorm.io/gorm/logger"
)

// newGORMLogger returns a GORM [gormlogger.Interface] that bridges to [log/slog].
//
// Log levels:
//   - SQL duration > slowThreshold → slog.WarnContext  ("slow query")
//   - SQL error                    → slog.ErrorContext ("query error")
//   - otherwise                    → slog.DebugContext ("query")
func newGORMLogger(slowThreshold time.Duration) gormlogger.Interface {
	return &gormLogger{
		slowThreshold: slowThreshold,
		level:         gormlogger.Warn,
	}
}

// gormLogger implements [gormlogger.Interface] and routes GORM log events to slog.
type gormLogger struct {
	slowThreshold time.Duration
	level         gormlogger.LogLevel
}

var _ gormlogger.Interface = (*gormLogger)(nil)

// LogMode returns a copy of the logger with the given log level.
func (l *gormLogger) LogMode(level gormlogger.LogLevel) gormlogger.Interface {
	panic("not implemented")
}

// Info logs an informational message.
func (l *gormLogger) Info(ctx context.Context, msg string, data ...any) {
	panic("not implemented")
}

// Warn logs a warning message.
func (l *gormLogger) Warn(ctx context.Context, msg string, data ...any) {
	panic("not implemented")
}

// Error logs an error message.
func (l *gormLogger) Error(ctx context.Context, msg string, data ...any) {
	panic("not implemented")
}

// Trace logs a SQL statement after it completes.
// Emits a Warn-level "slow query" entry when elapsed > l.slowThreshold.
// Emits an Error-level entry when err is non-nil.
// Emits a Debug-level entry otherwise.
func (l *gormLogger) Trace(ctx context.Context, begin time.Time, fc func() (sql string, rowsAffected int64), err error) {
	panic("not implemented")
}
