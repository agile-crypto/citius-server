package db

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	stderrors "errors"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-core/errors"
)

// Translating driver and SQLSTATE errors into a stable vocabulary is one of
// this layer's primary jobs: callers must branch on *meaning*, never on driver
// strings or vendor error numbers.
//
// The meaning has two parts. The code is citius-core's backend-neutral
// errors.Code (CodeConflict, CodeNotFound, CodeUnavailable, ...), which is what
// callers branch on and what the gRPC status is derived from. The reason, for
// the conditions that have one, is a sentinel of this package (ErrDeadlock,
// ErrStaleVersion, ... in reasons.go), matched with stderrors.Is when a caller
// needs the detail. No storage-specific errors.Code exists.
//
// Classification is split along the dialect line. This package classifies what
// no dialect owns: GORM sentinels, context cancellation, database/sql and
// network conditions. The dialect's own vocabulary (SQLSTATE on PostgreSQL,
// result codes on SQLite) is classified by the [Driver] the handle was opened
// with, so a dialect's codes are only ever read for that dialect's errors, and
// this package names no driver.
//
// Mapping applied here (code, reason):
//
//	gorm.ErrRecordNotFound                                → CodeNotFound
//	gorm.ErrDuplicatedKey                                 → CodeAlreadyExists
//	gorm.ErrForeignKeyViolated                            → CodeFailedPrecondition, ErrForeignKeyViolated
//	gorm.ErrInvalidData, ErrPrimaryKeyRequired,
//	  ErrModelValueRequired, ErrInvalidField, …           → CodeInvalidArgument
//	gorm.ErrNotImplemented, ErrUnsupportedDriver, …       → CodeNotImplemented
//	(then the driver's ClassifyError)
//	sql.ErrConnDone, driver.ErrBadConn, context errors,
//	  connection refused and other transport failures     → CodeUnavailable
//	no space left on device                               → CodeDataLoss
//	already an *errors.Error                              → code preserved, Op extended
//	anything else                                         → CodeInternal
//
// ErrStaleVersion is never produced by translation. A compare-and-swap that
// loses simply affects zero rows; only the repository knows whether a version
// guard was in effect, and reports it through [CheckRows].

// wrapError converts a GORM or driver-level error into an *errors.Error carrying
// the appropriate code, attaches the storage reason when there is one, and
// extends the Op chain with op.
//
// Every [Handle] method funnels its errors through wrapError before returning,
// which is what guarantees callers never see an unclassified driver error. An
// error that is already an *errors.Error keeps its code and is only wrapped, so
// a meaning assigned deeper in the layer is never overwritten by a shallower one.
//
// The cause is always retained, so stderrors.Is against a driver or GORM
// sentinel, and stderrors.As against a driver type, still match after
// translation. The reason is matched the same way. The message reads
// "op: db: deadlock: <driver text>".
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

	class, ok := classify(driver, err)
	if !ok {
		class = Class{Code: errors.CodeInternal}
	}
	if class.Reason != nil {
		err = withReason(class.Reason, err)
	}
	return errors.Wrap(ctx, op, err, errors.WithCode(class.Code))
}

// withReason attaches a storage reason in front of cause, keeping both
// reachable with stderrors.Is and stderrors.As. It is the one place the
// layer builds an error without errors.New/Wrap: the result is always wrapped
// into an *errors.Error by the caller.
func withReason(reason, cause error) error {
	return fmt.Errorf("%w: %w", reason, cause) //nolint:forbidigo // reason + cause, wrapped into *errors.Error by the caller
}

// classify maps an error to a [Class], in three stages:
//
//  1. GORM sentinels, which are dialect-independent. With TranslateError
//     enabled, as [New] enables it, the dialector has already folded its own
//     driver's unique and foreign-key errors onto these.
//  2. The dialect's own vocabulary, through driver.ClassifyError. A nil driver
//     skips this stage.
//  3. Transport and lifecycle conditions, which belong to database/sql and the
//     network rather than to any dialect.
//
// It returns false when the error is not recognizably a database error,
// letting [wrapError] fall back to CodeInternal.
func classify(driver Driver, err error) (Class, bool) {
	if err == nil {
		return Class{}, false
	}

	switch {
	case stderrors.Is(err, gorm.ErrRecordNotFound):
		return Class{Code: errors.CodeNotFound}, true
	case stderrors.Is(err, gorm.ErrDuplicatedKey):
		return Class{Code: errors.CodeAlreadyExists}, true
	case stderrors.Is(err, gorm.ErrForeignKeyViolated):
		return Class{Code: errors.CodeFailedPrecondition, Reason: ErrForeignKeyViolated}, true
	case stderrors.Is(err, gorm.ErrInvalidData),
		stderrors.Is(err, gorm.ErrInvalidField),
		stderrors.Is(err, gorm.ErrInvalidValue),
		stderrors.Is(err, gorm.ErrInvalidValueOfLength),
		stderrors.Is(err, gorm.ErrPrimaryKeyRequired),
		stderrors.Is(err, gorm.ErrModelValueRequired),
		stderrors.Is(err, gorm.ErrEmptySlice),
		stderrors.Is(err, gorm.ErrMissingWhereClause),
		stderrors.Is(err, gorm.ErrCheckConstraintViolated):
		return Class{Code: errors.CodeInvalidArgument}, true
	case stderrors.Is(err, gorm.ErrNotImplemented),
		stderrors.Is(err, gorm.ErrUnsupportedDriver),
		stderrors.Is(err, gorm.ErrUnsupportedRelation):
		return Class{Code: errors.CodeNotImplemented}, true
	}

	if driver != nil {
		if class, ok := driver.ClassifyError(err); ok {
			return class, true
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
		return Class{Code: errors.CodeUnavailable}, true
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
func classifyDriverMessage(err error) (Class, bool) {
	msg := strings.ToLower(err.Error())

	switch {
	case strings.Contains(msg, "sql: database is closed"),
		strings.Contains(msg, "connection refused"),
		strings.Contains(msg, "connection reset by peer"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "no such host"),
		strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "server closed the connection"):
		return Class{Code: errors.CodeUnavailable}, true

	case strings.Contains(msg, "no space left on device"):
		return Class{Code: errors.CodeDataLoss}, true
	}

	return Class{}, false
}

// defaultRetryable is the retry classifier [Handle.DoTx] uses when the caller
// supplies none. It reports true for CodeConflict, the conflicts a bounded retry
// can genuinely resolve (a lost compare-and-swap, a serialization failure, a
// deadlock), and false for everything else.
//
// Notably it reports false for CodeUnavailable: a connection failure or an
// exhausted retry budget is not resolved by retrying inside the same loop, and
// treating it as retryable is how a local outage becomes a retry storm.
//
// Callers replace this wholesale with [WithRetryable]; the layer never overrides
// the caller's classifier.
func defaultRetryable(err error) bool {
	return errors.IsConflict(err)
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
// statement that affected no row is CodeConflict with reason [ErrStaleVersion]
// when guarded is true (the statement carried a version predicate), and
// CodeNotFound when it is false. The choice depends on whether a guard was
// used, not on why no row matched: one UPDATE ... WHERE id = ? AND version = ?
// cannot tell "no such row" from "stale version" (spec §5.3).
//
// CodeConflict is retried by the default [Handle.DoTx] classifier, so a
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
		return errors.Wrap(ctx, op, ErrStaleVersion, errors.WithCode(errors.CodeConflict),
			errors.WithMessage("version guard matched no row: the row was changed or removed concurrently"))
	}
	return errors.New(ctx, op, errors.CodeNotFound, "no row matched")
}
