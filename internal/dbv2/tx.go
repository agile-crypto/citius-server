package dbv2

import (
	"context"
	"database/sql"
	stderr "errors"
	"math/rand/v2"
	"time"

	"github.com/agile-crypto/citius-server/internal/errors"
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

// runInTx opens a transaction, builds a transaction-scoped *DB with [newDB],
// passes it to handler as both Reader and Writer, and commits or rolls back on
// the handler's return.
//
// It performs exactly one attempt; the retry loop belongs to [DB.DoTx].
//
// The transaction-scoped handle inherits the *construction* options, not the
// per-call ones: a retry limit or a backoff curve chosen for this unit of work
// says nothing about the individual statements inside it, and leaking them into
// every statement would make the handler's behaviour depend on how its caller
// configured the transaction.
func (db *DB) runInTx(ctx context.Context, handler TxHandler, opts options) error {
	const op errors.Op = "dbv2.(DB).runInTx"

	sqlTxOpts := &sql.TxOptions{
		Isolation: opts.withTxIsolation.sqlIsolationLevel(),
		ReadOnly:  opts.withReadOnly,
	}

	tx := db.underlying.WithContext(ctx).Begin(sqlTxOpts)
	if tx.Error != nil {
		return wrapErrorIfNotNil(ctx, op, tx.Error)
	}
	// enforce rollback if the transaction panics
	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback().Error
			panic(r)
		}
	}()
	rollbackFromErr := func(srcErr error) error {
		err := errors.Wrap(ctx, op, srcErr)
		if rbErr := tx.Rollback().Error; rbErr != nil {
			return stderr.Join(err, wrapErrorIfNotNil(ctx, op, rbErr))
		}
		return err
	}
	txTimestamp, err := db.computeTxTimestamp(ctx, opts)
	if err != nil {
		return rollbackFromErr(err)
	}
	txOpts := getOptsFrom(db.opts, WithTxTimestamp(txTimestamp))
	txDB := newDB(tx, db.dbName, txOpts)

	if err := handler(ctx, txDB, txDB); err != nil {
		return rollbackFromErr(err)
	}

	if err := tx.Commit().Error; err != nil {
		return rollbackFromErr(err)
	}
	return nil
}

func (db *DB) computeTxTimestamp(ctx context.Context, opts options) (time.Time, error) {
	const op errors.Op = "dbv2.(DB).computeTxTimestamp"
	if !opts.withTxTimestamp.IsZero() && !db.IsTx() {
		return time.Time{}, errors.New(ctx, op, errors.CodeInvalidArgument,
			"transaction's start timestamp cannot be set outside a transaction")
	}
	if db.IsTx() && opts.withTxTimestamp.IsZero() {
		return time.Time{}, errors.New(ctx, op, errors.CodeInvalidArgument,
			"transaction in progress but start timestamp is missing")
	}
	if db.IsTx() {
		return opts.withTxTimestamp, nil
	}
	switch db.dbName {
	case DBNameSQLite:
		return db.underlying.NowFunc(), nil
	case DBNamePostgres:
		var now time.Time
		tx := db.underlying.WithContext(ctx).Raw("SELECT CURRENT_TIMESTAMP").Scan(&now)
		if tx.Error != nil {
			return time.Time{}, wrapErrorIfNotNil(ctx, op, tx.Error)
		}
		return now, nil
	default:
		return time.Time{}, errors.New(ctx, op, errors.CodeInternal,
			"unsupported database name: %q", db.dbName)
	}
}
