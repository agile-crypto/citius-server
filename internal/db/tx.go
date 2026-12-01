package db

import (
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"hash/maphash"
	"math/rand/v2"
	"time"

	"github.com/agile-crypto/citius-server/internal/errors"
	"gorm.io/gorm"
)

// Backoff computes the delay between [Handle.DoTx] retry attempts.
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
	// Note: G404 linting is disabled here because the layer does not use the random number for security,
	// only for desynchronization. The Go standard library's rand package is sufficient for that purpose.
	//nolint:gosec
	return time.Duration(rand.Int64N(int64(ceiling)))
}

var (
	_ Backoff = ConstBackoff{}
	_ Backoff = ExpBackoff{}
)

// DoTx implements [Handle.DoTx].
func (db *DB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error {
	const op errors.Op = "db.(DB).DoTx"

	if handler == nil {
		return errors.New(ctx, op, errors.CodeInvalidArgument, "handler must not be nil")
	}
	opts := getOptsFrom(db.opts, opt...)

	if db.IsTx() && !opts.withNestedTransaction {
		// Join the outer transaction: no BEGIN, no COMMIT, no retry. A handler
		// error propagates so the owner of the transaction can roll the whole
		// unit of work back.
		return handler(ctx, db)
	}

	backoff := opts.withBackoff
	if backoff == nil {
		backoff = ConstBackoff{Wait: DefaultBackoffWait}
	}

	for attempt := 0; ; attempt++ {
		err := db.guard(ctx, op, opts, func(ctx context.Context) error {
			return db.runInTx(ctx, handler, opts)
		})
		if err == nil {
			return nil
		}
		if !isRetryable(opts, err) {
			return errors.Wrap(ctx, op, err)
		}
		if attempt >= opts.withRetryLimit {
			return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable),
				errors.WithMessage("retry limit of %d exhausted", opts.withRetryLimit))
		}

		timer := time.NewTimer(backoff.Next(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Wrap(ctx, op, ctx.Err(), errors.WithCode(errors.CodeUnavailable))
		case <-timer.C:
		}
	}
}

// runInTx runs handler as one transaction attempt and hands it a
// transaction-scoped handle built with [newDB] and a [txConfig].
//
// It performs exactly one attempt; the retry loop belongs to [DB.DoTx]. Two
// shapes reach it:
//
//   - Outside a transaction it issues BEGIN / COMMIT.
//   - Inside one, reached only with [WithNestedTransaction], it establishes a
//     SAVEPOINT before the handler and rolls back to it on error, leaving the
//     outer transaction alive. On success the savepoint commits with the
//     enclosing transaction.
//
// BEGIN / COMMIT / ROLLBACK are issued here rather than through GORM's
// Transaction helper because Transaction discards the result of Rollback and
// RollbackTo. A rollback that itself fails is logged and joined onto the
// returned error, with the handler's error first so the code predicates keep
// reporting what actually went wrong.
//
// A panic in the handler rolls the attempt back before propagating.
//
// The transaction-scoped handle inherits the construction options, not the
// per-call ones: a retry limit chosen for this unit of work says nothing about
// an inner DoTx.
func (db *DB) runInTx(ctx context.Context, handler TxHandler, opts options) error {
	const op errors.Op = "db.(DB).runInTx"

	if err := db.checkTxOptionsSupport(ctx, op, opts); err != nil {
		return err
	}

	readOnly := opts.withReadOnly || opts.withTxIsolation == IsolationReadOnlyDeferrable
	nested := db.IsTx() && opts.withNestedTransaction

	tx, rollbackFn, err := db.beginAttempt(ctx, op, opts, nested, readOnly)
	if err != nil {
		return err
	}

	// A panic must not leave the transaction open. The flag rather than a plain
	// defer keeps the non-panicking paths in charge of their own rollback, where
	// the rollback's error is still returnable.
	panicked := true
	defer func() {
		if !panicked {
			return
		}
		if rbErr := rollbackFn(); isRollbackFailure(rbErr) {
			db.logRollbackFailure(ctx, rbErr)
		}
	}()

	err = db.runHandler(ctx, tx, op, opts, readOnly && !nested, handler)
	panicked = false

	if err != nil {
		if rbErr := rollbackFn(); isRollbackFailure(rbErr) {
			db.logRollbackFailure(ctx, rbErr)
			return newRollbackFailure(ctx, op, err, rbErr)
		}
		return err
	}

	if !nested {
		if err := db.endSQLiteReadOnly(ctx, op, tx, readOnly); err != nil {
			_ = rollbackFn()
			return err
		}
		if err := tx.Commit().Error; err != nil {
			return wrapErrorIfNotNil(ctx, op, db.dialect, err)
		}
	}
	return nil
}

// beginAttempt opens one attempt: a SAVEPOINT when nested, BEGIN otherwise. It
// returns the transaction's *gorm.DB and the function that undoes the attempt.
func (db *DB) beginAttempt(ctx context.Context, op errors.Op, opts options, nested, readOnly bool) (*gorm.DB, func() error, error) {
	tx := db.underlying.WithContext(ctx)

	if nested {
		spName := fmt.Sprintf("sp_%d", new(maphash.Hash).Sum64())
		tx = tx.SavePoint(spName)
		if tx.Error != nil {
			return nil, nil, wrapErrorIfNotNil(ctx, op, db.dialect, tx.Error)
		}
		return tx, func() error { return tx.RollbackTo(spName).Error }, nil
	}

	sqlTxOpts := &sql.TxOptions{
		Isolation: opts.withTxIsolation.sqlIsolationLevel(),
		ReadOnly:  readOnly,
	}
	if db.dialect == DialectSQLite {
		// The SQLite driver accepts these and then ignores them: isolation is
		// always serializable there, and read-only is enforced with query_only
		// instead (see runHandler).
		sqlTxOpts = &sql.TxOptions{}
	}
	tx = tx.Begin(sqlTxOpts)
	if tx.Error != nil {
		return nil, nil, wrapErrorIfNotNil(ctx, op, db.dialect, tx.Error)
	}
	return tx, func() error {
		// Clear query_only before the connection goes back to the pool: the
		// pragma belongs to the connection, not to the transaction.
		resetErr := db.endSQLiteReadOnly(ctx, op, tx, readOnly)
		return stderrors.Join(tx.Rollback().Error, resetErr)
	}, nil
}

// runHandler prepares the transaction (DEFERRABLE, SQLite read-only), records
// its start time, and runs the handler on the transaction-scoped handle.
//
// The start time is read from NowFunc, the process clock, rather than from the
// database: it costs no round trip and is the same on both dialects (spec §4.4).
// A nested transaction keeps the outer transaction's configuration.
func (db *DB) runHandler(ctx context.Context, tx *gorm.DB, op errors.Op, opts options, beginReadOnly bool, handler TxHandler) error {
	cfg := db.tx
	if cfg == nil {
		if err := applyDeferrable(ctx, op, tx, db.dialect, opts); err != nil {
			return err
		}
		if beginReadOnly && db.dialect == DialectSQLite {
			if err := tx.Exec("PRAGMA query_only = ON").Error; err != nil {
				return wrapErrorIfNotNil(ctx, op, db.dialect, err)
			}
		}
		cfg = &txConfig{txStartTime: tx.NowFunc()}
	}
	txHandle := newDB(tx, db.dialect, db.opts, cfg)
	return wrapErrorIfNotNil(ctx, op, db.dialect, handler(ctx, txHandle))
}

// endSQLiteReadOnly clears query_only before COMMIT or ROLLBACK. The pragma is a
// property of the connection, not of the transaction, so leaving it set would
// make the pooled connection read-only for its next user. PRAGMA is not
// transactional in SQLite, so it runs while the transaction is still open.
func (db *DB) endSQLiteReadOnly(ctx context.Context, op errors.Op, tx *gorm.DB, readOnly bool) error {
	if !readOnly || db.dialect != DialectSQLite {
		return nil
	}
	return wrapErrorIfNotNil(ctx, op, db.dialect, tx.Exec("PRAGMA query_only = OFF").Error)
}

// newRollbackFailure reports two failures as one error: cause, which ended the
// transaction, and rbErr, the rollback that was supposed to undo it and did not.
//
// The two are joined, so errors.Is finds either; the join is wrapped in a node
// carrying CodeFailedRollback, so [errors.IsFailedRollback] answers on the
// outermost node while the other predicates still reach cause one step down.
// cause must come first in the join.
//
// The unit of work stays retryable on the strength of cause alone: a failed
// rollback is nearly always a connection that died, taking the server-side
// transaction with it. A caller who would rather not replay it says so with
// [WithRetryable].
func newRollbackFailure(ctx context.Context, op errors.Op, cause, rbErr error) error {
	return errors.Wrap(ctx, op, stderrors.Join(cause, rbErr),
		errors.WithCode(errors.CodeFailedRollback),
		errors.WithMessage("%s", LogMsgRollbackFailed))
}

// isRollbackFailure reports whether err from a rollback is worth surfacing.
//
// A transaction that is already finished is not a failed rollback: database/sql
// rolls a transaction back itself when its context is cancelled, so the layer's
// own ROLLBACK then returns sql.ErrTxDone.
func isRollbackFailure(err error) bool {
	return err != nil &&
		!stderrors.Is(err, sql.ErrTxDone) &&
		!stderrors.Is(err, gorm.ErrInvalidTransaction)
}

// logRollbackFailure reports a rollback that itself failed. It is logged even
// though it is also returned: the caller acts on the handler's error, while an
// operator needs to see this one.
func (db *DB) logRollbackFailure(ctx context.Context, err error) {
	if err == nil {
		return
	}
	db.opts.withLogger.ErrorContext(ctx, LogMsgRollbackFailed, logAttrError, err.Error())
}

// checkTxOptionsSupport refuses transaction options the active dialect cannot
// honour, rather than letting them be accepted and ignored.
//
// SQLite's driver accepts every sql.IsolationLevel while implementing only its
// own serializable behaviour, so a silently dropped level would leave a caller
// believing a guarantee was in force.
func (db *DB) checkTxOptionsSupport(ctx context.Context, op errors.Op, opts options) error {
	switch db.dialect {
	case DialectPostgres:
		return nil
	case DialectSQLite:
		switch opts.withTxIsolation {
		case IsolationDefault, IsolationSerializable:
			return nil
		default:
			return errors.New(ctx, op, errors.CodeNotImplemented,
				"isolation level %d is not supported by dialect %q",
				opts.withTxIsolation, db.dialect)
		}
	default:
		return errors.New(ctx, op, errors.CodeInternal, "unsupported database name: %q", db.dialect)
	}
}

// applyDeferrable emits SET TRANSACTION for [IsolationReadOnlyDeferrable].
// database/sql cannot express DEFERRABLE, and PostgreSQL requires it before the
// transaction's first query, which is where this runs.
func applyDeferrable(ctx context.Context, op errors.Op, tx *gorm.DB, dialect Dialect, opts options) error {
	if opts.withTxIsolation != IsolationReadOnlyDeferrable || dialect != DialectPostgres {
		return nil
	}
	res := tx.Exec("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE")
	return wrapErrorIfNotNil(ctx, op, dialect, res.Error)
}

// txConfig is what a transaction knows about itself and a connection does not.
//
// The handle carries it as a pointer, so its presence answers [DB.IsTx]: there is
// no state in which a handle reports a transaction but has no start time to give
// [DB.Now].
type txConfig struct {
	// txStartTime is read from NowFunc immediately after BEGIN, and is the time
	// every row written in this transaction carries (spec §4.4).
	txStartTime time.Time
}
