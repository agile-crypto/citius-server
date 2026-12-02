package db

// Test helpers for the white-box tests of package db: stubs and log capture.
// The tests that need a real database live in package db_test
// (db_integration_test.go, testhelper_integration_test.go), which can open
// either dialect.

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// vetError is the error type returned by validation stubs in tests.
type vetError struct{ msg string }

func (e *vetError) Error() string { return e.msg }

// stubDriver is a [Driver] with no dialect vocabulary, for unit tests that need
// a driver but no database.
type stubDriver struct{ dialect Dialect }

func (s stubDriver) Dialect() Dialect                              { return s.dialect }
func (stubDriver) Dialector() gorm.Dialector                       { return nil }
func (stubDriver) ClassifyError(error) errors.Code                 { return errors.CodeUnknown }
func (stubDriver) CheckTxOptions(context.Context, TxOptions) error { return nil }
func (stubDriver) SQLTxOptions(TxOptions) *sql.TxOptions           { return &sql.TxOptions{} }
func (stubDriver) AfterBegin(context.Context, *gorm.DB, TxOptions) error {
	return nil
}
func (stubDriver) BeforeEnd(context.Context, *gorm.DB, TxOptions) error {
	return nil
}

var _ Driver = stubDriver{}

// ---------------------------------------------------------------------------
// Stubs
// ---------------------------------------------------------------------------

// stubBreaker is a [CircuitBreaker] whose state the test sets directly, so
// breaker behaviour can be verified without depending on a real breaker's
// thresholds or timing.
type stubBreaker struct {
	// Open makes Execute reject without calling fn.
	Open bool

	// HalfOpen makes State report CircuitHalfOpen while still admitting calls.
	HalfOpen bool

	// ExecErr is returned instead of the default when Open is true.
	ExecErr error

	// Calls counts Execute invocations, including rejected ones.
	Calls int

	// Passed counts invocations that actually ran fn.
	Passed int
}

// Execute records the call and either rejects it or runs fn.
func (s *stubBreaker) Execute(_ context.Context, fn func() error) error {
	s.Calls++
	if s.Open {
		if s.ExecErr != nil {
			return s.ExecErr
		}
		return &vetError{msg: "circuit open"}
	}
	s.Passed++
	return fn()
}

// State reports the state the test configured.
func (s *stubBreaker) State() CircuitState {
	switch {
	case s.Open:
		return CircuitOpen
	case s.HalfOpen:
		return CircuitHalfOpen
	default:
		return CircuitClosed
	}
}

var _ CircuitBreaker = (*stubBreaker)(nil)

// stubBackoff is a [Backoff] that records the attempt numbers it was asked about
// and returns a fixed delay, so retry tests can assert the sequence of attempts
// without waiting on real delays.
type stubBackoff struct {
	// Delay is returned for every attempt; keep it at or near zero to keep tests
	// fast.
	Delay time.Duration

	// Attempts records every attempt number passed to Next, in order.
	Attempts []int
}

// Next records attempt and returns Delay.
func (s *stubBackoff) Next(attempt int) time.Duration {
	s.Attempts = append(s.Attempts, attempt)
	return s.Delay
}

var _ Backoff = (*stubBackoff)(nil)

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

// captureLogs redirects the default slog logger to a buffer for the duration of
// the test. Returns the buffer and the slog logger. Tests can assert on emitted records,
// through the buffer.
//
// level sets the minimum level captured; pass slog.LevelDebug to capture
// everything the layer emits.
func captureLogs(t *testing.T, level slog.Level) (*bytes.Buffer, *slog.Logger) {
	t.Helper()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))
	return &buf, logger
}
