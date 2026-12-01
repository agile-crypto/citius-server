package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	stderrors "errors"
	"strings"

	"github.com/mattn/go-sqlite3"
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
//	25006 read-only transaction / SQLite READONLY (8)     → CodeInvalidArgument
//	gorm.ErrInvalidData, ErrPrimaryKeyRequired,
//	  ErrModelValueRequired, ErrInvalidField              → CodeInvalidArgument
//	already an *errors.Error                              → code preserved, Op extended
//	anything else                                         → CodeInternal
//
// Three implementation choices are deliberate and load-bearing:
//
//   - SQLite BUSY/LOCKED maps to CodeSerializationFailure. With busy_timeout and
//     immediate transactions, BUSY means the writer lock was not obtained in
//     time; retrying the unit of work with backoff is the right response, the
//     same as for PostgreSQL 40001.
//   - CodeStaleVersion is never produced by translation. A compare-and-swap that
//     loses simply affects zero rows; only the repository knows whether a
//     version guard was in effect, and reports it through [CheckRows].
//   - SQLSTATE is read through the structural interface { SQLState() string },
//     which pgx's *pgconn.PgError satisfies, so no PostgreSQL driver is named.
//     SQLite result codes are read from mattn/go-sqlite3's sqlite3.Error, the one
//     driver type this package names.

// wrapErrorIfNotNil converts a GORM or driver-level error into an *errors.Error carrying
// the appropriate Code, and extends the Op chain with op.
//
// Every [Handle] method funnels its errors through wrapErrorIfNotNil before
// returning, which is what guarantees callers never see a driver type. An error
// that is already an *errors.Error keeps its code and is only wrapped, so a
// meaning assigned deeper in the layer is never overwritten by a shallower one.
//
// The cause is always retained, so errors.Is against a driver or GORM sentinel
// still matches after translation.
//
// dialect selects the dialect whose driver errors are recognized; see
// [classifyDriverError].
//
// Returns nil when err is nil.
func wrapErrorIfNotNil(ctx context.Context, op errors.Op, dialect Dialect, err error) error {
	if err == nil {
		return nil
	}

	// An error that already carries a domain meaning keeps it: errors.Wrap
	// inherits the code of an *errors.Error and only extends the Op chain.
	var domain *errors.Error
	if errors.As(err, &domain) {
		return errors.Wrap(ctx, op, err)
	}

	code := classifyDriverError(dialect, err)
	if code == errors.CodeUnknown {
		code = errors.CodeInternal
	}
	return errors.Wrap(ctx, op, err, errors.WithCode(code))
}

// classifyDriverError maps a driver-level error to an *errors.Code, for
// conditions GORM does not surface as one of its sentinel errors.
//
// Classification proceeds in three stages, and the middle one is scoped to the
// dialect actually in use:
//
//  1. GORM sentinels, which are dialect-independent — with TranslateError
//     enabled, as [New] enables it, the dialector has already folded its own
//     driver's unique and foreign-key errors onto these.
//  2. The dialect's own vocabulary: SQLSTATE for PostgreSQL, result codes for
//     SQLite. DialectUnknown skips this stage: without a
//     dialect there is no vocabulary to read, and guessing is what this
//     structure exists to prevent.
//  3. Transport and lifecycle conditions, which belong to database/sql and the
//     network rather than to any dialect.
//
// It reports CodeUnknown when the error is not recognizably a driver error,
// letting [wrapErrorIfNotNil] fall back to CodeInternal.
func classifyDriverError(dialect Dialect, err error) errors.Code {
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

	// The dialect's own vocabulary. DialectUnknown falls through with nothing
	// attempted.
	switch dialect {
	case DialectPostgres:
		// SQLSTATE, read through an anonymous interface so that no PostgreSQL
		// driver package is imported: *pgconn.PgError carries a SQLState method.
		var stater interface{ SQLState() string }
		if stderrors.As(err, &stater) {
			if code := classifySQLState(stater.SQLState()); code != errors.CodeUnknown {
				return code
			}
		}
	case DialectSQLite:
		// SQLite result codes from sqlite driver
		var sqliteErr sqlite3.Error
		if stderrors.As(err, &sqliteErr) {
			if code := classifySQLiteCode(sqliteErr.Code); code != errors.CodeUnknown {
				return code
			}
		}
	default:
		// No dialect, no vocabulary to read. Fall through to the last-resort
		// message classifier.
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
	case "25006": // read_only_sql_transaction: a write in a WithReadOnly transaction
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

// classifySQLiteCode maps a SQLite primary result code to a domain code.
//
// BUSY and LOCKED are SQLite's form of write contention: it serializes writers
// with a database-level lock, where PostgreSQL would report 40001 or 40P01. They
// map onto CodeSerializationFailure so the retry loop means the same thing on
// both dialects — the equivalence that lets the loop be tested without a server.
//
// The codes matched are primary result codes (the low byte). The extended codes
// SQLite layers on top — SQLITE_BUSY_SNAPSHOT and the rest — refine the reason
// without changing what the caller should do, so they are deliberately not
// distinguished.
// It is tied to github.com/mattn/go-sqlite3, the driver gorm.io/driver/sqlite
// links.
func classifySQLiteCode(code sqlite3.ErrNo) errors.Code {
	switch code {
	case sqlite3.ErrBusy, sqlite3.ErrLocked:
		return errors.CodeSerializationFailure
	case sqlite3.ErrCorrupt, sqlite3.ErrNotADB, sqlite3.ErrIoErr, sqlite3.ErrFull:
		// Corruption, an unreadable file, an I/O failure or a full disk: the same
		// family PostgreSQL reports as class 53, 58 and XX.
		return errors.CodeDataLoss
	case sqlite3.ErrReadonly:
		// A write in a WithReadOnly transaction (query_only), the SQLite form of
		// PostgreSQL's 25006.
		return errors.CodeInvalidArgument
	case sqlite3.ErrConstraint:
		// Reached only when TranslateError did not fold the constraint onto a GORM
		// sentinel — a CHECK or NOT NULL violation rather than a unique or foreign
		// key one.
		return errors.CodeInvalidArgument
	}
	return errors.CodeUnknown
}

// classifyDriverMessage is the last-resort classifier, used for conditions no
// driver exposes as anything but a message.
//
// Chief among them is database/sql's unexported "sql: database is closed"
// sentinel, and the net package's error texts. Message matching is fragile by
// nature — it matches any error whose text happens to contain the phrase — so it
// is confined to this function, to conditions that belong to no dialect, and is
// consulted only after every structural check has declined. Anything a dialect
// reports as a code is classified in [classifySQLState] or [classifySQLiteCode]
// instead.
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
// It returns res.Error, translated, when set. Otherwise a statement that affected
// no row is CodeStaleVersion when guarded is true (the statement carried a
// version predicate) and CodeNotFound when it is false. The choice depends on
// whether a guard was used, not on why no row matched: one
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
		return wrapErrorIfNotNil(ctx, op, ReadDialect(res.Name()), res.Error)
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
