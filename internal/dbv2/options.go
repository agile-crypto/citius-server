package dbv2

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/core"
	"github.com/agile-crypto/citius-server/internal/oplog"
	"github.com/agile-crypto/citius-server/internal/wrapping"
)

// Option configures a [DB], a [SwapSafeDB], or a single operation.
//
// Construction options are resolved once by [Open] / [NewSwapSafe] and frozen on
// the handle. Every other option is resolved per call, layered over the handle's
// defaults.
//
// Each interface method documents the options that apply to it; an option a
// method does not use is silently ignored. Only combinations of mutually
// incompatible options are rejected, with CodeInvalidArgument (for example
// [WithOperation] together with [WithOplog]).
type Option func(*options)

// Defaults applied by [getDefaultOptions].
const (
	// DefaultDomain is the audit shard used when [WithDomain] is not given.
	DefaultDomain = "global"

	// DefaultVersionColumn is the column [WithVersion] guards when
	// [WithVersionColumn] is not given.
	DefaultVersionColumn = "version"

	// DefaultRetryLimit is the number of retries [Writer.DoTx] performs when
	// [WithRetryLimit] is not given.
	DefaultRetryLimit = 3

	// DefaultSlowQueryThreshold is the duration above which a statement is
	// logged at Warn level when [WithSlowQueryThreshold] is not given.
	DefaultSlowQueryThreshold = 200 * time.Millisecond

	// DefaultMaxIdleConns is the idle-connection cap when [WithMaxIdleConns] is
	// not given.
	DefaultMaxIdleConns = 2

	// DefaultBackoffWait is the fixed delay of the default [ConstBackoff].
	DefaultBackoffWait = 20 * time.Millisecond
)

// IsolationLevel is the transaction isolation level requested by
// [WithTxIsolation]. It is applied before the transaction's first statement.
type IsolationLevel int

const (
	// IsolationDefault leaves the level to the database (READ COMMITTED on
	// PostgreSQL).
	IsolationDefault IsolationLevel = iota

	// IsolationReadCommitted requests READ COMMITTED explicitly.
	IsolationReadCommitted

	// IsolationRepeatableRead requests REPEATABLE READ.
	IsolationRepeatableRead

	// IsolationSerializable requests SERIALIZABLE. Required for multi-row
	// invariants that optimistic locking on a single row cannot protect; expect
	// CodeSerializationFailure and retry.
	IsolationSerializable

	// IsolationReadOnlyDeferrable requests READ ONLY DEFERRABLE, which never
	// takes a snapshot that can abort. For long conflict-free reports.
	IsolationReadOnlyDeferrable
)

// LockMode is the row-locking clause requested by [WithLockForUpdate].
type LockMode int

const (
	// LockNone takes no row lock.
	LockNone LockMode = iota

	// LockForUpdate emits FOR UPDATE: the reader blocks until conflicting locks
	// are released.
	LockForUpdate

	// LockForUpdateSkipLocked emits FOR UPDATE SKIP LOCKED: already-locked rows
	// are omitted from the result instead of blocking. The work-queue claiming
	// primitive.
	LockForUpdateSkipLocked

	// LockForUpdateNoWait emits FOR UPDATE NOWAIT: a conflicting lock fails
	// immediately rather than blocking.
	LockForUpdateNoWait

	// LockForShare emits FOR SHARE: concurrent readers are allowed, writers are
	// not.
	LockForShare
)

// ConflictAction selects what an ON CONFLICT clause does, see [WithOnConflict].
type ConflictAction int

const (
	// ConflictDoNothing emits DO NOTHING: the conflicting insert becomes a
	// no-op. Zero rows affected reports "already present" — observe it with
	// [WithReturnRowsAffected].
	ConflictDoNothing ConflictAction = iota

	// ConflictDoUpdate emits DO UPDATE SET for the columns named in
	// [OnConflict.UpdateColumns].
	ConflictDoUpdate
)

// OnConflict describes an ON CONFLICT clause.
type OnConflict struct {
	// Columns is the conflict target: the columns of the unique index or
	// constraint whose violation is being absorbed. Required.
	Columns []string

	// Action is DO NOTHING or DO UPDATE.
	Action ConflictAction

	// UpdateColumns names the columns to overwrite when Action is
	// [ConflictDoUpdate]. Ignored otherwise; empty with DO UPDATE is
	// CodeInvalidArgument.
	UpdateColumns []string
}

// BeforeWriteFn is the hook registered by [WithBeforeWrite]. r and w are scoped
// to the write's transaction, so the hook may read and write atomically with it.
// value is the model being written. A non-nil return aborts the write.
type BeforeWriteFn func(ctx context.Context, r Reader, w Writer, value any) error

// AfterWriteFn is the hook registered by [WithAfterWrite]. r and w are scoped to
// the write's transaction; a non-nil return rolls the write back atomically.
type AfterWriteFn func(ctx context.Context, r Reader, w Writer, value any) error

// VetForWriteFn is the validator registered by [WithVetForWrite]. It runs after
// the model's own core.VetForWriter, if the model implements one.
type VetForWriteFn func(ctx context.Context, op core.WriteOp, value any) error

// RetryableFn classifies an error as worth retrying, see [WithRetryable].
type RetryableFn func(error) bool

// PreMigrationHook runs before a migration is applied, see
// [WithPreMigrationHook]. A non-nil return aborts the migration run.
type PreMigrationHook func(ctx context.Context, r Reader, w Writer) error

// options is the resolved option set. Zero values mean "not requested"; the
// defaults that are not the zero value are installed by [getDefaultOptions].
type options struct {
	// --- construction (§8.1) -------------------------------------------------
	withReadReplicas       []gorm.Dialector
	withMaxOpenConns       int
	withMaxIdleConns       int
	withConnMaxLifetime    time.Duration
	withCircuitBreaker     CircuitBreaker
	withSlowQueryThreshold time.Duration
	withDebug              bool
	withQueryTimeout       time.Duration
	withOplogWrapper       wrapping.AEADWrapper
	withOplogKeyName       string
	withHasher             wrapping.Hasher
	withLogger             *slog.Logger

	// --- result shaping (§8.2) -----------------------------------------------
	withWhereClause string
	withWhereArgs   []any
	withLimit       int
	withOrder       string
	withTableName   string

	// --- write shaping (§8.3) ------------------------------------------------
	withFieldMasks             []string
	withNullPaths              []string
	withVersion                *uint32
	withVersionColumn          string
	withOnConflict             *OnConflict
	withLockForUpdate          LockMode
	withReturnRowsAffected     *int64
	withSkipDefaultTransaction bool

	// --- write-safety hooks (§8.4) -------------------------------------------
	withBeforeWrite     BeforeWriteFn
	withAfterWrite      AfterWriteFn
	withVetForWrite     VetForWriteFn
	withSkipVetForWrite bool
	withHooksBackoff    Backoff
	withHooksRetryLimit int

	// --- transaction control (§8.5) ------------------------------------------
	withRetryLimit        int
	withBackoff           Backoff
	withRetryable         RetryableFn
	withTxIsolation       IsolationLevel
	withReadOnly          bool
	withNestedTransaction bool

	// --- routing and consistency (§8.6) --------------------------------------
	withPrimary     bool
	withLSN         string
	withLSNTimeout  time.Duration
	withLSNRequired bool

	// --- oplog / audit (§8.7) ------------------------------------------------
	withDomain        string
	withOperation     *oplog.Operation
	withOplog         bool
	withOplogMetadata map[string]string

	// --- schema (§8.8) -------------------------------------------------------
	withMigrationLock    uint64
	withMigrationLockSet bool
	withPreMigrationHook PreMigrationHook
}

// getDefaultOptions returns the option set used when no Option is supplied.
func getDefaultOptions() options {
	return options{
		withMaxIdleConns:       DefaultMaxIdleConns,
		withSlowQueryThreshold: DefaultSlowQueryThreshold,
		withLogger:             slog.Default(),
		withVersionColumn:      DefaultVersionColumn,
		withLockForUpdate:      LockNone,
		withRetryLimit:         DefaultRetryLimit,
		withBackoff:            ConstBackoff{Wait: DefaultBackoffWait},
		withTxIsolation:        IsolationDefault,
		withDomain:             DefaultDomain,
	}
}

// getOpts resolves opt over the defaults. Nil options are skipped, so callers
// may pass a conditionally-constructed option without a guard.
func getOpts(opt ...Option) options {
	opts := getDefaultOptions()
	for _, o := range opt {
		if o != nil {
			o(&opts)
		}
	}
	return opts
}

// getOptsFrom resolves opt over base rather than over the package defaults. It
// is how a per-call option set inherits the handle's construction-time
// configuration (pool, breaker, logging, audit wrapper).
func getOptsFrom(base options, opt ...Option) options {
	resolved := base
	for _, o := range opt {
		if o != nil {
			o(&resolved)
		}
	}
	return resolved
}

// ---------------------------------------------------------------------------
// §8.1 — Construction (New, NewSwapSafe)
// ---------------------------------------------------------------------------

// WithReadReplicas registers one or more read-replica dialectors, enabling
// SELECT statements to round-robin across replicas while transactions stay on
// the primary.
//
// Enables read offloading in multi-replica deployments. Use [WithPrimary] on
// individual reads that must not see a lagging replica.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithReadReplicas(replicas ...gorm.Dialector) Option {
	return func(o *options) {
		if replicas == nil {
			o.withReadReplicas = []gorm.Dialector{}
		} else {
			o.withReadReplicas = replicas
		}
	}
}

// WithMaxOpenConns caps the total number of open pooled connections, bounding
// database-side resource use and back-pressuring the application instead of the
// database. Zero (the default) means unlimited.
//
// Should always be set explicitly in production.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithMaxOpenConns(n int) Option {
	return func(o *options) { o.withMaxOpenConns = n }
}

// WithMaxIdleConns caps the number of retained idle connections, trading
// reconnect cost against idle resource use. Default [DefaultMaxIdleConns].
//
// Has effect only in [Open] / [NewSwapSafe].
func WithMaxIdleConns(n int) Option {
	return func(o *options) { o.withMaxIdleConns = n }
}

// WithConnMaxLifetime forces periodic connection recycling, so the pool picks up
// a failover, a DNS change or a credential rotation instead of pinning to a dead
// primary. Zero (the default) means connections are reused indefinitely.
//
// Should always be set in production.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithConnMaxLifetime(d time.Duration) Option {
	return func(o *options) { o.withConnMaxLifetime = d }
}

// WithCircuitBreaker installs a [CircuitBreaker] in front of every operation and
// [DB.Ping], so a degraded database produces an immediate CodeUnavailable rather
// than a pile-up on a saturated pool.
//
// Use in production services; omit in tests. Trip thresholds are the breaker
// implementation's concern, not this layer's.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithCircuitBreaker(cb CircuitBreaker) Option {
	return func(o *options) { o.withCircuitBreaker = cb }
}

// WithSlowQueryThreshold sets the duration above which a statement is logged at
// Warn level as "slow query". Default [DefaultSlowQueryThreshold].
//
// Enables contention and gray-failure diagnosis.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithSlowQueryThreshold(d time.Duration) Option {
	return func(o *options) { o.withSlowQueryThreshold = d }
}

// WithDebug enables verbose per-statement logging.
//
// For local development and targeted incident debugging. Never a production
// default: it logs statement text for every query.
//
// Has effect only in [Open] / [NewSwapSafe].
func WithDebug() Option {
	return func(o *options) { o.withDebug = true }
}

// WithQueryTimeout sets a statement deadline, bounding how long a statement may
// hold locks and limiting the blast radius of a gray failure. Zero (the default)
// means no layer-imposed deadline.
//
// Set a default in [Open] and override it per call on operations that legitimately
// run longer (a migration, a large report).
func WithQueryTimeout(d time.Duration) Option {
	return func(o *options) { o.withQueryTimeout = d }
}

// WithOplogWrapper supplies the AEAD wrapper that protects audit entry payloads
// at rest.
//
// It is required for any audit write: [WithOplog] without a configured wrapper
// fails with CodeInvalidArgument rather than writing a plaintext payload. Set
// once at startup from the crypto subsystem; requiring it per call would leak
// deployment infrastructure into every repository.
func WithOplogWrapper(w wrapping.AEADWrapper) Option {
	return func(o *options) { o.withOplogWrapper = w }
}

// WithHasher supplies the hasher that computes the audit chain's entry hashes.
//
// It is required for any audit write and for chain verification: the layer names
// no hash algorithm of its own, so without a hasher there is nothing to chain
// with. The hasher writes under a single algorithm and verifies under whichever
// algorithm produced a given hash, which is what lets a chain written before a
// hash migration still verify afterwards.
func WithHasher(h wrapping.Hasher) Option {
	return func(o *options) { o.withHasher = h }
}

// WithOplogKeyName names the wrapping key used for audit payloads.
//
// Set the deployment default in [Open]; override per operation during a
// key-rotation window. The key name and the version the wrapper actually used
// are recorded on every entry, so entries written under a retired key remain
// readable.
func WithOplogKeyName(keyName string) Option {
	return func(o *options) { o.withOplogKeyName = keyName }
}

// WithLogger sets the slog logger used by the DB layer. GORM's logs are
// routed to the slog logger. Default is the default slog logger.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) { o.withLogger = logger }
}

// ---------------------------------------------------------------------------
// §8.2 — Result shaping
// ---------------------------------------------------------------------------

// WithWhereClause appends an additional parameterized WHERE predicate. args must
// match the placeholders in where.
//
// The layer owns parameterization; the caller owns the predicate's meaning.
func WithWhereClause(where string, args ...any) Option {
	return func(o *options) {
		o.withWhereClause = where
		o.withWhereArgs = args
	}
}

// WithLimit bounds the number of rows returned. Zero (the default) means no limit.
//
// Use for relay batches, reconciler sweeps and paginated list APIs — anything
// that must not materialize an unbounded result set.
//
// Applies to [Reader.FindWhere].
func WithLimit(n int) Option {
	return func(o *options) { o.withLimit = n }
}

// WithOrder imposes an ORDER BY clause, e.g. "create_time asc".
//
// Required for any paged read to be correct, for FIFO draining, and for ordered
// audit reads ("version asc"). Without it row order is undefined.
//
// Applies to [Reader.FindWhere].
func WithOrder(order string) Option {
	return func(o *options) { o.withOrder = order }
}

// WithTableName overrides the GORM-derived table name for one operation.
//
// Use to target shards, partitions or migration shadow tables with the same Go
// model. It is also how the audit subsystem reaches its per-domain tables.
func WithTableName(name string) Option {
	return func(o *options) { o.withTableName = name }
}

// ---------------------------------------------------------------------------
// §8.3 — Write shaping
// ---------------------------------------------------------------------------

// WithFieldMasks restricts a write to exactly the named columns.
//
// This defeats GORM's zero-value ambiguity — a false, 0 or "" that would
// otherwise be silently omitted is written — and prevents full-row clobbering.
// The mask is also recorded on the audit operation, without which replaying an
// UPDATE produces the wrong result.
//
// Use on every partial update. Maps directly onto protobuf FieldMask semantics.
// Must be disjoint from [WithNullPaths]; overlap is CodeInvalidArgument.
func WithFieldMasks(cols ...string) Option {
	return func(o *options) { o.withFieldMasks = cols }
}

// WithNullPaths sets the named columns to NULL.
//
// The other half of a correct partial update: [WithFieldMasks] cannot express
// "clear this optional field", because a nil Go value is indistinguishable from
// "not in the mask".
//
// Must be disjoint from [WithFieldMasks]; overlap is CodeInvalidArgument.
func WithNullPaths(cols ...string) Option {
	return func(o *options) { o.withNullPaths = cols }
}

// WithVersion turns a write into a compare-and-swap on a version column: the
// statement is guarded by "version = *v" and increments the column on success.
// Zero rows affected is reported as CodeStaleVersion, never CodeNotFound.
//
// This is the lost-update prevention primitive, and what makes an application
// read-modify-write safe. Deciding whether to retry or surface the conflict is
// the caller's; [Writer.DoTx] retries CodeStaleVersion by default.
//
// The guarded column is named by [WithVersionColumn], so no base type or
// interface is imposed on the model. A repository should apply this on every
// write to its aggregate rather than leaving it to callers to remember.
//
// Applies to [Writer.Update] and [Writer.Delete].
func WithVersion(v *uint32) Option {
	return func(o *options) { o.withVersion = v }
}

// WithVersionColumn names the column guarded by [WithVersion]. Default
// [DefaultVersionColumn].
//
// Has effect only together with [WithVersion].
func WithVersionColumn(name string) Option {
	return func(o *options) { o.withVersionColumn = name }
}

// WithOnConflict emits an ON CONFLICT clause, making an insert idempotent: a
// retried create either does nothing or updates the named columns instead of
// failing with CodeAlreadyExists.
//
// This is the primitive behind idempotency-key reservation, audit and outbox
// dedup, creates on a natural unique business key, and idempotent migration
// seeding. Pair it with [WithReturnRowsAffected] to observe whether the row was
// actually inserted — DO NOTHING reports success either way.
//
// The idempotency-key scheme itself is the application's; this option only makes
// the conflicting insert safe.
//
// Applies to [Writer.Create].
func WithOnConflict(oc OnConflict) Option {
	return func(o *options) { o.withOnConflict = &oc }
}

// WithLockForUpdate emits a row-locking clause on a read.
//
// Use where optimistic retries would thrash, and [LockForUpdateSkipLocked] to
// claim work-queue rows without workers queueing behind one another. Choosing
// pessimistic over optimistic locking is the application's contention decision.
//
// Only meaningful inside a transaction: a lock taken outside one is released
// immediately.
//
// Applies to [Reader.LookupByID], [Reader.LookupWhere] and [Reader.FindWhere].
func WithLockForUpdate(mode LockMode) Option {
	return func(o *options) { o.withLockForUpdate = mode }
}

// WithReturnRowsAffected stores the statement's rows-affected count in n.
//
// Required to use [WithVersion] and [WithOnConflict] correctly: zero rows is how
// a stale compare-and-swap and a conflict no-op are observed. Without it the
// distinction is invisible to the caller.
func WithReturnRowsAffected(n *int64) Option {
	return func(o *options) { o.withReturnRowsAffected = n }
}

// WithSkipDefaultTransaction disables the default transaction that GORM wraps
// around every CREATE, UPDATE and DELETE. This avoids the overhead of savepoints
// caused by the default transaction, but it also means that if a statement fails,
// the database may be left in a partially updated state.
//
// Use with caution and only when you are sure that the operation is safe to perform without a transaction.
func WithSkipDefaultTransaction() Option {
	return func(o *options) { o.withSkipDefaultTransaction = true }
}

// ---------------------------------------------------------------------------
// §8.4 — Write-safety hooks
// ---------------------------------------------------------------------------

// WithBeforeWrite registers a hook run immediately before the write's statement,
// inside the write's transaction. A non-nil return aborts the write.
//
// The layer opens that transaction itself, so the hook, the statement and any
// [WithAfterWrite] hook either all succeed or all roll back. What rolls back is
// what the database holds: an effect the hook performs *outside* the database —
// a published message, a counter, a call to another service — is the caller's to
// undo, and the layer neither tracks nor reverses it. The transaction may be
// retried under [WithHooksRetries], which runs the hook again.
//
// Cannot be used on a handle that is already transaction-scoped ([Writer.IsTx]
// reports true): the hook retry policy and the enclosing transaction's would
// conflict, so hooks are confined to single-statement writes. Passing one inside
// a transaction is CodeInvalidArgument.
//
// Cannot be combined with [WithOplog]; passing both is CodeInvalidArgument.
func WithBeforeWrite(fn BeforeWriteFn) Option {
	return func(o *options) { o.withBeforeWrite = fn }
}

// WithAfterWrite registers a hook run after a successful write, inside the same
// transaction. A non-nil return triggers a rollback of the entire transaction —
// the statement's row included.
//
// The atomicity guarantee, its limit for non-database effects, and the
// restriction to non-transactional handles are the same as for
// [WithBeforeWrite].
//
// When [WithOperation] is also set, it is filled before this hook runs, so the
// hook may act on the recorded descriptor (e.g. batch it into an outbox).
// Cannot be combined with [WithOplog]; passing both is CodeInvalidArgument.
func WithAfterWrite(fn AfterWriteFn) Option {
	return func(o *options) { o.withAfterWrite = fn }
}

// WithVetForWrite registers a caller-supplied validator invoked at the write
// choke point, after the model's own core.VetForWriter.
//
// Use for rules that do not belong on the model: request-scoped, cross-aggregate
// or policy-derived. It is additive — it does not replace the model's validator.
func WithVetForWrite(fn VetForWriteFn) Option {
	return func(o *options) { o.withVetForWrite = fn }
}

// WithSkipVetForWrite bypasses any vetting before writing (both the model's
// core.VetForWriter and any additional [WithVetForWrite] option).
//
// A controlled, auditable escape hatch for trusted system and migration writes.
// Never a default: every use is a claim that the value was validated elsewhere,
// and should be reviewable as such.
func WithSkipVetForWrite() Option {
	return func(o *options) { o.withSkipVetForWrite = true }
}

// WithHooksRetries sets the retry policy of the transaction the layer opens for
// [WithBeforeWrite] / [WithAfterWrite].
//
// A hooked write is a transaction of the layer's own making, and a transaction
// needs a retry policy. The default is **no retry** (limit 0): retrying is a
// decision only the caller can make, and a hook re-runs on every attempt — which
// is safe for what it writes to the database, since that rolls back, and unsafe
// for anything it does outside one. Ask for retries only when the hooks are
// idempotent in that wider sense.
//
// limit bounds the retries *after* the first attempt, as [WithRetryLimit] does;
// backoff is the delay curve, as [WithBackoff]. A nil backoff falls back to the
// package default.
//
// It has no effect without a hook: without one there is no layer-opened
// transaction to retry.
//
// Applies to [Writer.Create], [Writer.Update] and [Writer.Delete].
func WithHooksRetries(backoff Backoff, limit int) Option {
	return func(o *options) {
		o.withHooksBackoff = backoff
		o.withHooksRetryLimit = limit
	}
}

// ---------------------------------------------------------------------------
// §8.5 — Transaction control
// ---------------------------------------------------------------------------

// WithRetryLimit bounds the number of retries [Writer.DoTx] performs after the
// initial attempt. Default [DefaultRetryLimit]. Exhaustion returns
// CodeUnavailable wrapping the last cause.
func WithRetryLimit(n int) Option {
	return func(o *options) { o.withRetryLimit = n }
}

// WithBackoff selects the delay curve between retry attempts. Default is
// [ConstBackoff] with [DefaultBackoffWait].
func WithBackoff(b Backoff) Option {
	return func(o *options) { o.withBackoff = b }
}

// WithRetryable replaces the default retry classifier.
//
// The layer owns the retry loop; this option is how the caller owns the policy.
// Use it to retry a domain-specific error the layer cannot know about, or to stop
// retrying one the default would.
//
// The default classifier retries CodeStaleVersion, CodeSerializationFailure,
// CodeDeadlock and CodeTicketAlreadyRedeemed.
func WithRetryable(fn RetryableFn) Option {
	return func(o *options) { o.withRetryable = fn }
}

// WithTxIsolation sets the transaction's isolation level, applied before its
// first statement.
//
// Use [IsolationSerializable] for multi-row invariants that single-row optimistic
// locking cannot protect, and [IsolationReadOnlyDeferrable] for long
// conflict-free reports. The choice is the application's; the layer only applies
// it.
func WithTxIsolation(level IsolationLevel) Option {
	return func(o *options) { o.withTxIsolation = level }
}

// WithReadOnly marks the transaction read-only, so an accidental write fails and
// the transaction can be routed to a replica.
//
// Use for reports, list endpoints and verification passes.
func WithReadOnly() Option {
	return func(o *options) { o.withReadOnly = true }
}

// WithNestedTransaction makes [Writer.DoTx] always open a transaction of its
// own, instead of joining one the caller has already opened, if any. It has no
// effect outside a transaction.
//
// Without it — the default — DoTx **joins** an active transaction: the handler
// runs on the existing transaction, issues no BEGIN and no COMMIT, runs no retry
// loop (replaying only the inner body of a transaction the caller owns would not
// replay the caller's earlier statements), and a handler error propagates so the
// outer DoTx can roll the whole unit of work back. This is what lets a repository
// method enlist in an orchestrator's transaction rather than double-committing.
//
// With it, DoTx opens a new transaction unconditionally. Inside an existing one
// that is a *nested* transaction in GORM's sense: a SAVEPOINT before the handler,
// rolled back to on failure, leaving the outer transaction alive — so the caller
// may absorb the inner error and carry on. Outside any transaction the option
// changes nothing, since DoTx opens a real transaction either way.
//
// Only transactions opened by [Writer.DoTx] are of concern here. The savepoints
// GORM emits around its own default per-statement transactions are unaffected.
//
// Use it for a sub-operation whose failure should not cost the transaction — an
// optional enrichment, a best-effort side write. Joining (the default) is correct
// whenever the sub-operation is part of the same invariant.
func WithNestedTransaction() Option {
	return func(o *options) { o.withNestedTransaction = true }
}

// ---------------------------------------------------------------------------
// §8.6 — Routing and consistency
// ---------------------------------------------------------------------------

// WithPrimary forces a read to the primary, bypassing replica routing.
//
// Required for any read that feeds a versioned write: a compare-and-swap guard
// computed from a lagging replica produces either a spurious conflict or a lost
// update. Also the way to bypass a cache that fronts replica reads.
func WithPrimary() Option {
	return func(o *options) { o.withPrimary = true }
}

// WithLSNWait waits, up to timeout, for the chosen replica to replay past lsn
// before issuing the read, falling back to the primary when the deadline passes.
//
// This is the read-your-writes primitive: capture the commit LSN of a write, then
// pass it to the follow-up read. The layer provides the wait; how long to wait
// and when to pin to the primary instead is the application's policy.
func WithLSNWait(lsn string, timeout time.Duration) Option {
	return func(o *options) {
		o.withLSN = lsn
		o.withLSNTimeout = timeout
		o.withLSNRequired = true
	}
}

// ---------------------------------------------------------------------------
// §8.7 — Oplog / audit
// ---------------------------------------------------------------------------

// WithDomain selects the audit domain shard (default [DefaultDomain]).
//
// Mutual exclusion is per domain, so two transactions in different domains never
// compete for a sequence number. Resources whose mutations must be totally
// ordered relative to each other must therefore share a domain — one domain per
// package is the intended granularity.
//
// Applies to every audit operation and to any write carrying [WithOplog] or
// [WithOperation].
func WithDomain(domain string) Option {
	return func(o *options) { o.withDomain = domain }
}

// WithOperation fills a caller-owned operation descriptor — operation type,
// resolved table name, encoded value, field masks, null paths, and the write
// options that changed what the statement did — instead of writing an audit
// entry.
//
// It is filled only when the statement actually mutated a row: a lost
// compare-and-swap, an unmatched guard predicate, or an ON CONFLICT DO NOTHING
// no-op leaves the descriptor untouched.
//
// This is how several mutations become one audit entry per transaction, which is
// the recommended default: an entry per mutation destroys the transaction
// boundary in the log. Collect the descriptors during the transaction and append
// a single entry at the end.
//
// The descriptor is filled before [WithAfterWrite] runs, so an after-write hook
// may act on it.
//
// Mutually exclusive with [WithOplog]; passing both is CodeInvalidArgument.
func WithOperation(op *oplog.Operation) Option {
	return func(o *options) { o.withOperation = op }
}

// WithOplog writes a one-operation audit entry for this mutation, acquiring and
// redeeming a domain ticket inside the write's transaction.
//
// Use only for genuinely single-mutation transactions. Requires
// [WithOplogWrapper] on the handle; without it the write fails rather than
// storing a plaintext payload.
//
// Mutually exclusive with [WithOperation], passing both is CodeInvalidArgument.
// Cannot be combined with [WithAfterWrite] or [WithBeforeWrite]: the [WithOplog] option
// is essentially equivalent to a pre-defined set of hooks that handles oplog audits.
func WithOplog() Option {
	return func(o *options) { o.withOplog = true }
}

// WithOplogMetadata attaches queryable key/value context (eg. actor, request id,
// scope) to an audit entry.
func WithOplogMetadata(md map[string]string) Option {
	return func(o *options) { o.withOplogMetadata = md }
}

// ---------------------------------------------------------------------------
// §8.8 — Schema
// ---------------------------------------------------------------------------

// WithMigrationLock sets the advisory-lock key that serializes migration and
// seeding runs, so N replicas starting together apply them exactly once.
//
// Should always be set when more than one replica can start concurrently.
func WithMigrationLock(key uint64) Option {
	return func(o *options) {
		o.withMigrationLock = key
		o.withMigrationLockSet = true
	}
}

// WithPreMigrationHook registers a hook invoked before migrations are applied,
// to validate assumptions or repair a known bad state. A non-nil return aborts
// the run.
//
// The layer invokes the hook and contains no checks of its own.
func WithPreMigrationHook(fn PreMigrationHook) Option {
	return func(o *options) { o.withPreMigrationHook = fn }
}

// sqlIsolationLevel maps an [IsolationLevel] onto the database/sql level used to
// begin the transaction.
//
// [IsolationReadOnlyDeferrable] maps to SERIALIZABLE, which is the level
// PostgreSQL requires it to be combined with; the READ ONLY half comes from
// [WithReadOnly], and the DEFERRABLE half needs an explicit SET TRANSACTION that
// database/sql cannot express and that this layer does not yet emit.
func (l IsolationLevel) sqlIsolationLevel() sql.IsolationLevel {
	switch l {
	case IsolationReadCommitted:
		return sql.LevelReadCommitted
	case IsolationRepeatableRead:
		return sql.LevelRepeatableRead
	case IsolationSerializable, IsolationReadOnlyDeferrable:
		return sql.LevelSerializable
	default:
		return sql.LevelDefault
	}
}
