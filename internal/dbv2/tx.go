package dbv2

import (
	"context"
	"database/sql"
	"math/rand/v2"
	"time"

	"github.com/agile-crypto/citius-server/internal/errors"
	"gorm.io/gorm"
)

// Backoff computes the delay between [Writer.DoTx] retry attempts.
//
// The layer owns the retry loop and ships correct implementations; which curve to
// use is the caller's decision, made with [WithBackoff].
type Backoff interface {
	// Next returns the delay to wait before retry attempt number attempt.
	// attempt is zero-indexed: 0 is the delay before the first retry.
	Next(attempt int) time.Duration
}

// ConstBackoff waits a fixed duration before every retry.
//
// It is the package default (with [DefaultBackoffWait]) and the right choice for
// tests, where a deterministic delay keeps timing assertions stable. It is the
// wrong choice under real concurrency: a constant delay leaves competing clients
// synchronized, so they collide again on every attempt. Use [ExpBackoff] there.
type ConstBackoff struct {
	// Wait is the delay before each retry. A zero value retries immediately.
	Wait time.Duration
}

// Next implements [Backoff], returning Wait regardless of the attempt number.
func (c ConstBackoff) Next(_ int) time.Duration { return c.Wait }

// DefaultExpBackoffCap is the ceiling [ExpBackoff] applies when Cap is zero.
const DefaultExpBackoffCap = time.Second

// ExpBackoff implements truncated exponential backoff with full jitter:
//
//	ceiling = min(Cap, Base << attempt)
//	delay   = a random duration in [0, ceiling)
//
// The exponential growth relieves a contended resource; the jitter is the part
// that matters most, because it desynchronizes concurrent retriers that would
// otherwise re-collide in waves.
//
// The production default for anything concurrent.
//
// Reference: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
type ExpBackoff struct {
	// Base is the first ceiling, doubling with each attempt.
	// Defaults to [DefaultBackoffWait] when zero.
	Base time.Duration

	// Cap bounds the ceiling, so the delay cannot grow without limit.
	// Defaults to [DefaultExpBackoffCap] when zero.
	Cap time.Duration
}

// Next implements [Backoff] with truncated exponential backoff and full jitter.
// The returned duration is always in [0, Cap).
func (e ExpBackoff) Next(attempt int) time.Duration {
	base := e.Base
	if base <= 0 {
		base = DefaultBackoffWait
	}
	ceiling := e.Cap
	if ceiling <= 0 {
		ceiling = DefaultExpBackoffCap
	}
	if attempt < 0 {
		attempt = 0
	}

	// The shift is the trap here: a large attempt overflows int64 and wraps to a
	// negative duration, which would then be handed to the jitter as a bound.
	// Shifting only while the result stays positive and below the cap keeps the
	// ceiling monotonic and saturating rather than wrapping.
	if attempt < 63 {
		if shifted := base << uint(attempt); shifted > 0 && shifted < ceiling {
			ceiling = shifted
		}
	}
	if ceiling <= 0 {
		return 0
	}

	// Full jitter: the whole window, not a band around the ceiling. Returning the
	// ceiling itself would keep concurrent retriers in lockstep, which is the one
	// failure this type exists to prevent.
	return time.Duration(rand.Int64N(int64(ceiling)))
}

var (
	_ Backoff = ConstBackoff{}
	_ Backoff = ExpBackoff{}
)

// runInTx runs handler as one transaction attempt, builds the transaction-scoped
// handle with [newDB] and a [txConfig], and passes it to handler as both Reader
// and Writer.
//
// It performs exactly one attempt; the retry loop belongs to [DB.DoTx].
//
// Two shapes reach this method, and GORM's Transaction expresses both:
//
//   - Outside a transaction it issues BEGIN / COMMIT, applying sqlTxOptions.
//   - Inside one — reached only with [WithNestedTransaction] — it establishes a
//     SAVEPOINT before the handler and rolls back to it on error, leaving the
//     outer transaction alive.
//
// Which of the two applies is decided by [DB.DoTx], not here: DoTx joins an
// active transaction outright unless the caller asked for a nested one, so by the
// time runInTx is reached a transaction is always wanted. GORM's Transaction then
// picks the right shape from the connection it finds, which is why nesting is
// left enabled in gorm.Config (see [New]).
//
// Transaction also owns the rollback: on a handler error, a commit error, or a
// panic it rolls back (or rolls back to the savepoint) before returning, and a
// panic continues to propagate afterwards. The one thing it does not surface is a
// failure of the rollback *itself*, which leaves the connection in an unknown
// state; that is logged here, since it would otherwise be invisible.
//
// The transaction-scoped handle inherits the *construction* options, not the
// per-call ones: a retry limit or a backoff curve chosen for this unit of work
// says nothing about the individual statements inside it, and leaking them into
// every statement would make the handler's behaviour depend on how its caller
// configured the transaction. The two values that *are* properties of the
// transaction — its start time and whether it is read-only — travel in a
// [txConfig] instead of in the options, where they are named and required rather
// than optional.
func (db *DB) runInTx(ctx context.Context, handler TxHandler, opts options) error {
	const op errors.Op = "dbv2.(DB).runInTx"

	if err := db.checkTxOptionsSupport(ctx, op, opts); err != nil {
		return err
	}

	sqlTxOpts := &sql.TxOptions{
		Isolation: opts.withTxIsolation.sqlIsolationLevel(),
		// READ ONLY DEFERRABLE is read-only by definition; the caller does not
		// have to say so twice.
		ReadOnly: opts.withReadOnly || opts.withTxIsolation == IsolationReadOnlyDeferrable,
	}

	session := db.underlying.WithContext(ctx)

	err := session.Transaction(func(tx *gorm.DB) error {
		if err := applyDeferrable(ctx, op, tx, db.dbName, opts); err != nil {
			return err
		}

		txTimestamp, err := computeTxTimestamp(ctx, tx, db.dbName)
		if err != nil {
			return err
		}

		txHandle := newDB(tx, db.dbName, db.opts, &txConfig{
			txStartTime: txTimestamp,
			readOnly:    sqlTxOpts.ReadOnly,
		})

		return handler(ctx, txHandle, txHandle)
	}, sqlTxOpts)

	if err != nil {
		db.logRollbackFailure(ctx, session)
		return wrapErrorIfNotNil(ctx, op, err)
	}
	return nil
}

// logRollbackFailure reports a rollback that itself failed.
//
// GORM's Transaction discards the result of Rollback and RollbackTo, so a failed
// rollback would otherwise be silent — and a failed rollback is precisely the
// event that leaves the connection in an indeterminate state. The error is
// recorded on the session, which is the only place it survives.
func (db *DB) logRollbackFailure(ctx context.Context, session *gorm.DB) {
	if session.Error == nil {
		return
	}
	db.opts.withLogger.ErrorContext(ctx, LogMsgRollbackFailed,
		logAttrError, session.Error.Error())
}

// checkTxOptionsSupport refuses transaction options the active dialect cannot
// honour, rather than letting them be accepted and ignored.
//
// SQLite is the case that matters: its driver accepts every sql.IsolationLevel
// and every ReadOnly setting without complaint while implementing only its own
// serializable behaviour, so a silently-dropped level would leave a caller
// believing a guarantee was in force. §1 requires such a capability gap to fail
// at call time.
//
// [WithReadOnly] is deliberately absent here: the layer enforces it itself
// (see [DB.checkWritable]), so it is honoured on every dialect.
func (db *DB) checkTxOptionsSupport(ctx context.Context, op errors.Op, opts options) error {
	switch db.dbName {
	case DBNamePostgres:
		return nil
	case DBNameSQLite:
		switch opts.withTxIsolation {
		// SQLite serializes writers with a database-level lock, so these two are
		// the levels it genuinely provides.
		case IsolationDefault, IsolationSerializable:
			return nil
		default:
			return errors.New(ctx, op, errors.CodeNotImplemented,
				"isolation level %d is not supported by dialect %q",
				opts.withTxIsolation, db.dbName)
		}
	default:
		return errors.New(ctx, op, errors.CodeInternal,
			"unsupported database name: %q", db.dbName)
	}
}

// applyDeferrable emits SET TRANSACTION for [IsolationReadOnlyDeferrable].
//
// database/sql cannot express DEFERRABLE: sql.TxOptions carries an isolation
// level and a read-only flag and nothing else. PostgreSQL accepts the missing
// half as a statement, which must precede every query of the transaction — which
// is exactly where this runs.
func applyDeferrable(ctx context.Context, op errors.Op, tx *gorm.DB, dbName DBName, opts options) error {
	if opts.withTxIsolation != IsolationReadOnlyDeferrable || dbName != DBNamePostgres {
		return nil
	}
	res := tx.Exec("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE")
	return wrapErrorIfNotNil(ctx, op, res.Error)
}

// computeTxTimestamp returns the instant every row written in this transaction
// carries as its create and update time (Dev notes §1).
//
// It runs on the transaction's own handle, which is what makes the PostgreSQL
// branch meaningful: CURRENT_TIMESTAMP returns the transaction's start time
// inside a transaction and the statement time outside one, so asking a different
// pooled connection would return neither.
//
// SQLite has no transaction-start clock at all — CURRENT_TIMESTAMP there is the
// statement time — so the layer supplies one from NowFunc, taken once per
// transaction.
func computeTxTimestamp(ctx context.Context, tx *gorm.DB, dbName DBName) (time.Time, error) {
	const op errors.Op = "dbv2.computeTxTimestamp"

	switch dbName {
	case DBNameSQLite:
		return tx.NowFunc(), nil
	case DBNamePostgres:
		var now time.Time
		res := tx.WithContext(ctx).Raw("SELECT CURRENT_TIMESTAMP").Scan(&now)
		if res.Error != nil {
			return time.Time{}, wrapErrorIfNotNil(ctx, op, res.Error)
		}
		return now, nil
	default:
		return time.Time{}, errors.New(ctx, op, errors.CodeInternal,
			"unsupported database name: %q", dbName)
	}
}

// txConfig is what a transaction knows about itself and a connection does not.
//
// Neither value is an option. An option is something a caller may omit and the
// layer may default; a transaction always has a start time and always is or is
// not read-only, so both are required fields set once, by [DB.runInTx], on the
// handle it hands the handler.
//
// The handle carries it as a pointer, so its presence answers [DB.IsTx] and the
// two cannot disagree — there is no state in which a handle reports a transaction
// but has no start time to give [DB.Now], which is the mistake a separate boolean
// would make expressible.
type txConfig struct {
	// txStartTime is the instant every row written in this transaction carries as
	// its create and update time, so one unit of work produces one timestamp
	// (Dev notes §1).
	txStartTime time.Time

	// readOnly reports whether the transaction was opened read-only. The layer
	// enforces it itself rather than trusting the driver, so the guarantee holds
	// on every dialect (see [DB.checkWritable]).
	readOnly bool
}
