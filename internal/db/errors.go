package db

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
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
// Classification is split along the dialect line. This package classifies what
// no dialect owns: GORM sentinels, context cancellation, database/sql and
// network conditions. The dialect's own vocabulary (SQLSTATE on PostgreSQL,
// result codes on SQLite) is classified by the [Driver] the handle was opened
// with, so a dialect's codes are only ever read for that dialect's errors, and
// this package names no driver.
//
// Mapping applied here:
//
//	gorm.ErrRecordNotFound                                → CodeNotFound
//	gorm.ErrDuplicatedKey                                 → CodeAlreadyExists
//	gorm.ErrForeignKeyViolated                            → CodeForeignKeyViolated
//	gorm.ErrInvalidData, ErrPrimaryKeyRequired,
//	  ErrModelValueRequired, ErrInvalidField, …           → CodeInvalidArgument
//	(then the driver's ClassifyError)
//	sql.ErrConnDone, sqldriver.ErrBadConn, context errors,
//	  connection refused and other transport failures     → CodeUnavailable
//	no space left on device                               → CodeDataLoss
//	already an *errors.Error                              → code preserved, Op extended
//	anything else                                         → CodeInternal
//
// CodeStaleVersion is never produced by translation. A compare-and-swap that
// loses simply affects zero rows; only the repository knows whether a version
// guard was in effect, and reports it through [CheckRows].

// wrapError converts a GORM or driver-level error into an *errors.Error carrying
// the appropriate Code, and extends the Op chain with op.
//
// Every [Handle] method funnels its errors through wrapError before
// returning, which is what guarantees callers never see a driver type. An error
// that is already an *errors.Error keeps its code and is only wrapped, so a
// meaning assigned deeper in the layer is never overwritten by a shallower one.
//
// The cause is always retained, so errors.Is against a driver or GORM sentinel
// still matches after translation.
//
// driver classifies the dialect's own errors; see [classifyError].
//
// Returns nil when err is nil.
func wrapError(ctx context.Context, op errors.Op, driver Driver, err error) error {
	if err == nil {
		return nil
	}

	// An error that already carries a domain meaning keeps it: errors.Wrap
	// inherits the code of an *errors.Error and only extends the Op chain.
	var domain *errors.Error
	if errors.As(err, &domain) {
		return errors.Wrap(ctx, op, err)
	}

	code := classifyError(driver, err)
	if code == errors.CodeUnknown {
		code = errors.CodeInternal
	}
	return errors.Wrap(ctx, op, err, errors.WithCode(code))
}

// classifyError maps an error to a code, in three stages:
//
//  1. GORM sentinels, which are dialect-independent. With TranslateError
//     enabled, as [New] enables it, the dialector has already folded its own
//     driver's unique and foreign-key errors onto these.
//  2. The dialect's own vocabulary, through driver.ClassifyError. A nil driver
//     skips this stage.
//  3. Transport and lifecycle conditions, which belong to database/sql and the
//     network rather than to any dialect.
//
// It reports CodeUnknown when the error is not recognizably a database error,
// letting [wrapError] fall back to CodeInternal.
func classifyError(driver Driver, err error) errors.Code {
	if err == nil {
		return errors.CodeUnknown
	}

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

	if driver != nil {
		if code := driver.ClassifyError(err); code != errors.CodeUnknown {
			return code
		}
	}

	// Connection and context lifecycle. A cancelled or expired context must
	// never be swallowed into CodeInternal: the caller's deadline is the reason
	// the statement stopped, and it has to stay visible.
	switch {
	case stderrors.Is(err, sql.ErrConnDone),
		stderrors.Is(err, sqldriver.ErrBadConn),
		stderrors.Is(err, context.Canceled),
		stderrors.Is(err, context.DeadlineExceeded):
		return errors.CodeUnavailable
	}

	return classifyDriverMessage(err)
}

// classifyDriverMessage is the last-resort classifier, used for conditions no
// driver exposes as anything but a message.
//
// Chief among them is database/sql's unexported "sql: database is closed"
// sentinel, and the net package's error texts. Message matching is fragile by
// nature — it matches any error whose text happens to contain the phrase — so it
// is confined to this function, to conditions that belong to no dialect, and is
// consulted only after every structural check has declined. Anything a dialect
// reports as a code is classified by its [Driver] instead.
func classifyDriverMessage(err error) errors.Code {
	msg := strings.ToLower(err.Error())

	switch {
	case strings.Contains(msg, "sql: database is closed"),
		strings.Contains(msg, "connection refused"),
		strings.Contains(msg, "connection reset by peer"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "no such host"),
		strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "server closed the connection"):
		return errors.CodeUnavailable

	case strings.Contains(msg, "no space left on device"):
		return errors.CodeDataLoss
	}

	return errors.CodeUnknown
}

// defaultRetryable is the retry classifier [Handle.DoTx] uses when the caller
// supplies none. It reports true for the conflicts a bounded retry can genuinely
// resolve — a lost compare-and-swap, a serialization failure or a deadlock — and
// false for everything else.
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

// CheckRows interprets the result of a single-row UPDATE or DELETE.
//
// It returns res.Error when set, untranslated: CheckRows is called inside
// [Handle.Execute], which translates whatever its function returns. Otherwise a
// statement that affected no row is CodeStaleVersion when guarded is true (the
// statement carried a version predicate) and CodeNotFound when it is false. The
// choice depends on whether a guard was used, not on why no row matched: one
// UPDATE ... WHERE id = ? AND version = ? cannot tell "no such row" from "stale
// version" (spec §5.3).
//
// CodeStaleVersion is retried by the default [Handle.DoTx] classifier, so a
// repository that returns it from a DoTx handler gets the whole unit of work
// re-run.
func CheckRows(ctx context.Context, res *gorm.DB, guarded bool) error {
	const op errors.Op = "db.CheckRows"

	if res == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "result must not be nil")
	}
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected > 0 {
		return nil
	}
	if guarded {
		return errors.New(ctx, op, errors.CodeStaleVersion,
			"version guard matched no row: the row was changed or removed concurrently")
	}
	return errors.New(ctx, op, errors.CodeNotFound, "no row matched")
}
