package dbv2

import (
	"context"
	"database/sql"
	"database/sql/driver"
	stderrors "errors"
	"strings"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// Translating driver and SQLSTATE errors into the project's stable vocabulary is
// one of this layer's primary jobs: callers must branch on *meaning*, never on
// driver strings or vendor error numbers. Everything below serves that job.
//
// The vocabulary itself lives in internal/errors as Code values. Storage-specific
// meanings use dedicated codes (CodeStaleVersion, CodeSerializationFailure, …);
// meanings already covered by a generic code reuse it (CodeNotFound,
// CodeAlreadyExists, CodeInvalidArgument, CodeUnavailable, CodeDataLoss,
// CodeNotImplemented, CodeInternal).
//
// Mapping applied by wrapError:
//
//	gorm.ErrRecordNotFound                                → CodeNotFound
//	23505 unique violation / gorm.ErrDuplicatedKey        → CodeAlreadyExists
//	23503 / gorm.ErrForeignKeyViolated                    → CodeForeignKeyViolated
//	40001 serialization failure                           → CodeSerializationFailure
//	40P01 deadlock detected                               → CodeDeadlock
//	57P01, 08006, connection refused, I/O error           → CodeUnavailable
//	53100 disk full, corruption indicators                → CodeDataLoss
//	SQLite BUSY (5) / LOCKED (6)                          → CodeSerializationFailure
//	gorm.ErrInvalidData, ErrPrimaryKeyRequired,
//	  ErrModelValueRequired, ErrInvalidField              → CodeInvalidArgument
//	already an *errors.Error                              → code preserved, Op extended
//	anything else                                         → CodeInternal
//
// Three implementation choices are deliberate and load-bearing:
//
//   - SQLite BUSY/LOCKED maps to CodeSerializationFailure so that the test
//     dialect exercises the same retry path as PostgreSQL 40001. Without this
//     equivalence the retry loop could only be tested against a live Postgres.
//   - CodeStaleVersion is never produced here. It cannot be recognized from a
//     driver error at all: a compare-and-swap that loses simply affects zero
//     rows. Only the write path knows whether a [WithVersion] guard was in
//     effect, so it decides between CodeStaleVersion and
//     CodeNotFound.
//   - No driver package is imported. SQLSTATE is read through the structural
//     interface { SQLState() string }, which pgx's *pgconn.PgError satisfies,
//     and the remaining conditions are recognized from GORM sentinels, stdlib
//     sentinels, or — as a last resort — the driver message. That keeps this
//     package driver-agnostic, as the layer's import policy requires.

// wrapErrorIfNotNil converts a GORM or driver-level error into an *errors.Error carrying
// the appropriate Code, and extends the Op chain with op.
//
// Every [Reader] and [Writer] method funnels its errors through wrapErrorIfNotNil before
// returning, which is what guarantees callers never see a driver type. An error
// that is already an *errors.Error keeps its code and is only wrapped, so a
// meaning assigned deeper in the layer is never overwritten by a shallower one.
//
// The cause is always retained, so errors.Is against a driver or GORM sentinel
// still matches after translation.
//
// Returns nil when err is nil.
func wrapErrorIfNotNil(ctx context.Context, op errors.Op, err error) error {
	if err == nil {
		return nil
	}

	// An error that already carries a domain meaning keeps it: errors.Wrap
	// inherits the code of an *errors.Error and only extends the Op chain.
	var domain *errors.Error
	if errors.As(err, &domain) {
		return errors.Wrap(ctx, op, err)
	}

	code := classifyDriverError(err)
	if code == errors.CodeUnknown {
		code = errors.CodeInternal
	}
	return errors.Wrap(ctx, op, err, errors.WithCode(code))
}

// classifyDriverError maps a driver-level error to an *errors.Code by inspecting
// GORM sentinels, SQLSTATE codes (PostgreSQL) or the driver message, for
// conditions GORM does not surface as one of its sentinel errors.
//
// It reports CodeUnknown when the error is not recognizably a driver error,
// letting wrapError fall back to CodeInternal.
func classifyDriverError(err error) errors.Code {
	if err == nil {
		return errors.CodeUnknown
	}

	// GORM sentinels first. When gorm.Config.TranslateError is enabled — as
	// [New] enables it — the dialector's ErrorTranslator has already folded
	// driver-specific unique/foreign-key codes onto these.
	switch {
	case stderrors.Is(err, gorm.ErrRecordNotFound):
		return errors.CodeNotFound
	case stderrors.Is(err, gorm.ErrDuplicatedKey):
		return errors.CodeAlreadyExists
	case stderrors.Is(err, gorm.ErrForeignKeyViolated):
		return errors.CodeForeignKeyViolated
	case stderrors.Is(err, gorm.ErrInvalidData),
		stderrors.Is(err, gorm.ErrInvalidField),
		stderrors.Is(err, gorm.ErrInvalidValue),
		stderrors.Is(err, gorm.ErrInvalidValueOfLength),
		stderrors.Is(err, gorm.ErrPrimaryKeyRequired),
		stderrors.Is(err, gorm.ErrModelValueRequired),
		stderrors.Is(err, gorm.ErrEmptySlice),
		stderrors.Is(err, gorm.ErrMissingWhereClause),
		stderrors.Is(err, gorm.ErrCheckConstraintViolated):
		return errors.CodeInvalidArgument
	case stderrors.Is(err, gorm.ErrNotImplemented),
		stderrors.Is(err, gorm.ErrUnsupportedDriver),
		stderrors.Is(err, gorm.ErrUnsupportedRelation):
		return errors.CodeNotImplemented
	}

	// SQLSTATE, read structurally so that no driver package is imported.
	var stater interface{ SQLState() string }
	if stderrors.As(err, &stater) {
		if code := classifySQLState(stater.SQLState()); code != errors.CodeUnknown {
			return code
		}
	}

	// Connection and context lifecycle. A cancelled or expired context must
	// never be swallowed into CodeInternal: the caller's deadline is the reason
	// the statement stopped, and it has to stay visible.
	switch {
	case stderrors.Is(err, sql.ErrConnDone),
		stderrors.Is(err, driver.ErrBadConn),
		stderrors.Is(err, context.Canceled),
		stderrors.Is(err, context.DeadlineExceeded):
		return errors.CodeUnavailable
	}

	return classifyDriverMessage(err)
}

// classifySQLState maps a PostgreSQL SQLSTATE to a domain code. Unlisted states
// fall back to their class (the first two characters) where the class alone is
// unambiguous.
func classifySQLState(state string) errors.Code {
	switch state {
	case "23505": // unique_violation
		return errors.CodeAlreadyExists
	case "23503": // foreign_key_violation
		return errors.CodeForeignKeyViolated
	case "23502", "23514": // not_null_violation, check_violation
		return errors.CodeInvalidArgument
	case "40001": // serialization_failure
		return errors.CodeSerializationFailure
	case "40P01": // deadlock_detected
		return errors.CodeDeadlock
	case "57P01", "57P02", "57P03": // admin_shutdown, crash_shutdown, cannot_connect_now
		return errors.CodeUnavailable
	}

	switch {
	case strings.HasPrefix(state, "08"): // connection exception
		return errors.CodeUnavailable
	case strings.HasPrefix(state, "53"): // insufficient resources (incl. 53100 disk full)
		return errors.CodeDataLoss
	case strings.HasPrefix(state, "58"): // system error (incl. 58030 io_error)
		return errors.CodeDataLoss
	case strings.HasPrefix(state, "XX"): // internal error (incl. XX001 data_corrupted)
		return errors.CodeDataLoss
	}
	return errors.CodeUnknown
}

// classifyDriverMessage is the last-resort classifier, used for conditions the
// driver exposes only as a message.
//
// It exists for two cases the structural paths above cannot reach: SQLite's
// BUSY/LOCKED (gorm.io/driver/sqlite deliberately avoids the CGO error type, so
// the extended result code is not reachable for these), and database/sql's
// unexported "sql: database is closed" sentinel. Message matching is fragile by
// nature; it is confined to this function so the fragility is contained and
// auditable.
func classifyDriverMessage(err error) errors.Code {
	msg := strings.ToLower(err.Error())

	switch {
	case strings.Contains(msg, "database is locked"),
		strings.Contains(msg, "database table is locked"):
		return errors.CodeSerializationFailure

	case strings.Contains(msg, "sql: database is closed"),
		strings.Contains(msg, "connection refused"),
		strings.Contains(msg, "connection reset by peer"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "no such host"),
		strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "server closed the connection"):
		return errors.CodeUnavailable

	case strings.Contains(msg, "disk i/o error"),
		strings.Contains(msg, "database disk image is malformed"),
		strings.Contains(msg, "no space left on device"),
		strings.Contains(msg, "database or disk is full"):
		return errors.CodeDataLoss
	}

	return errors.CodeUnknown
}

// defaultRetryable is the retry classifier [Writer.DoTx] uses when the caller
// supplies none. It reports true for the conflicts a bounded retry can genuinely
// resolve — a lost compare-and-swap, a serialization failure, a deadlock, or a
// ticket another transaction redeemed first — and false for everything else.
//
// Notably it reports false for CodeUnavailable: a connection failure or an
// exhausted retry budget is not resolved by retrying inside the same loop, and
// treating it as retryable is how a local outage becomes a retry storm.
//
// Callers replace this wholesale with [WithRetryable]; the layer never overrides
// the caller's classifier.
func defaultRetryable(err error) bool {
	return errors.IsConcurrencyConflict(err)
}

// isRetryable applies the effective classifier for a resolved option set: the
// caller's [WithRetryable] when present, [defaultRetryable] otherwise.
func isRetryable(opts options, err error) bool {
	if err == nil {
		return false
	}
	if opts.withRetryable != nil {
		return opts.withRetryable(err)
	}
	return defaultRetryable(err)
}
