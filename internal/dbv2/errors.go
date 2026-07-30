package dbv2

import (
	"context"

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
// Two mappings are deliberate and load-bearing:
//
//   - SQLite BUSY/LOCKED maps to CodeSerializationFailure so that the test
//     dialect exercises the same retry path as PostgreSQL 40001. Without this
//     equivalence the retry loop could only be tested against a live Postgres.
//   - CodeStaleVersion is never produced here. It cannot be recognized from a
//     driver error at all: a compare-and-swap that loses simply affects zero
//     rows. Only the write path knows whether a [WithVersion] guard was in
//     effect, so it — not wrapError — decides between CodeStaleVersion and
//     CodeNotFound. Conflating the two would make the central retry decision
//     ("I lost a race" versus "it is gone") impossible for callers to make.

// wrapError converts a GORM or driver-level error into an *errors.Error carrying
// the appropriate Code, and extends the Op chain with op.
//
// Every [Reader] and [Writer] method funnels its errors through wrapError before
// returning, which is what guarantees callers never see a driver type. An error
// that is already an *errors.Error keeps its code and is only wrapped, so a
// meaning assigned deeper in the layer is never overwritten by a shallower one.
//
// Returns nil when err is nil.
func wrapError(ctx context.Context, op errors.Op, err error) error {
	return nil // phase 0: not implemented
}

// classifyDriverError maps a driver-level error to an *errors.Code by inspecting
// SQLSTATE codes (PostgreSQL) or extended result codes (SQLite), for conditions
// GORM does not surface as one of its sentinel errors.
//
// It reports CodeUnknown when the error is not recognizably a driver error,
// letting wrapError fall back to CodeInternal.
func classifyDriverError(err error) errors.Code {
	return errors.CodeUnknown // phase 0: not implemented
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

// Referenced by the mapping table above; kept so the GORM sentinel set is a
// compile-time dependency of this file rather than a comment.
var _ = gorm.ErrRecordNotFound
