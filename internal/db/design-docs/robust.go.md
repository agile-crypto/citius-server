// Package storage sketches the robustness layer that sits on top of the
// Reader/Writer db layer (the Boundary-style GORM wrapper we started from).
//
// The design follows four rules established in the failure-mode discussion:
//
//  1. The DB is the single source of truth; everything else is derived and
//     reconcilable. Never dual-write — cross-boundary effects go through the
//     outbox, written in the SAME transaction as the state change.
//  2. Every mutation carries an idempotency key so retries and ambiguous
//     commits ("did my COMMIT land?") are safe to replay blindly.
//  3. Operations are durable state machines with an explicit status column, so
//     restart RESUMES in-flight work instead of assuming clean state.
//  4. A level-triggered reconciler converges external reality to the DB, and is
//     crash-tolerant by construction (a missed edge is caught on the next pass).
//
// None of these interfaces perform I/O outside a caller-provided transaction
// unless documented otherwise: the caller owns the tx lifecycle, exactly as in
// the base Writer layer.
package storage

import (
	"context"
	"errors"
	"time"
)

// ---------------------------------------------------------------------------
// 0. Base layer (recap, abbreviated)
//
// These are the interfaces from the db layer we began with. They're restated
// here only so the new components below have something concrete to compose on.
// Assume the full method set from that layer.
// ---------------------------------------------------------------------------

type (
	Option  func(*options)
	options struct { /* WithVersion, WithOplog, OnConflict, WithReturnRowsAffected, ... */
	}
)

// TxHandler runs inside a retryable transaction. Anything it writes must be
// safe to apply more than once, because DoTx may replay it (reset generated
// PKs, don't rely on in-memory side effects surviving a retry).
type TxHandler func(Reader, Writer) error

type Reader interface {
	LookupById(ctx context.Context, resource any, opt ...Option) error
	SearchWhere(ctx context.Context, resources any, where string, args []any, opt ...Option) error
	// ... Query, ScanRows, Now (transaction-consistent timestamp), etc.
}

type Writer interface {
	// DoTx wraps handler in a transaction, retrying on retryable errors with the
	// given backoff. See RetryPolicy below — cap, backoff, AND jitter matter.
	DoTx(ctx context.Context, policy RetryPolicy, handler TxHandler) (RetryInfo, error)

	Create(ctx context.Context, i any, opt ...Option) error
	// Update takes an explicit field mask; WithVersion(v) makes it an optimistic
	// compare-and-swap — zero rows affected => stale write.
	Update(ctx context.Context, i any, fieldMask, setToNull []string, opt ...Option) (rows int, err error)
	Delete(ctx context.Context, i any, opt ...Option) (rows int, err error)
	// ... CreateItems, Exec, GetTicket/WriteOplogEntryWith, etc.
}

// ---------------------------------------------------------------------------
// 1. Retry policy — bounded, backed off, and JITTERED
//
// Uncoordinated retries synchronize into thundering herds; jitter is what
// breaks the synchronization. A circuit breaker at the dependency edge stops a
// struggling downstream from being buried under a retry storm.
// ---------------------------------------------------------------------------

type Backoff interface {
	// Duration returns the wait before attempt n. Implementations MUST add
	// randomized jitter (e.g. full-jitter: rand(0, base*2^n) capped at max).
	Duration(attempt uint) time.Duration
}

type RetryPolicy struct {
	MaxRetries uint
	Backoff    Backoff
	// Retryable classifies an error as worth retrying. At READ COMMITTED this is
	// typically just optimistic-lock collisions (stale version / ticket already
	// redeemed); at SERIALIZABLE it also matches serialization failures (40001).
	Retryable func(error) bool
}

type RetryInfo struct {
	Retries int
	Backoff time.Duration
}

// CircuitBreaker guards calls to an external dependency (publisher, remote
// service). Open => fail fast instead of piling on.
type CircuitBreaker interface {
	Do(ctx context.Context, fn func(context.Context) error) error
	State() BreakerState
}

type BreakerState int

const (
	BreakerClosed BreakerState = iota
	BreakerOpen
	BreakerHalfOpen
)

// ---------------------------------------------------------------------------
// 2. Idempotency
//
// A client-supplied key + a unique constraint turns "retry blindly" into a
// safe operation. The first attempt reserves the key inside the same tx as the
// work; a replay either sees the reservation and returns the stored outcome, or
// (if the first attempt died mid-flight) completes it. This is the answer to
// the ambiguous-commit problem: a timed-out COMMIT is just retried.
// ---------------------------------------------------------------------------

var (
	// ErrIdempotentReplay means this exact request already completed; the caller
	// should return the stored Response rather than redo the work.
	ErrIdempotentReplay = errors.New("storage: idempotent replay")
	// ErrIdempotencyKeyReuse means the same key arrived with a DIFFERENT request
	// body — a client bug or an attack, never a legitimate retry. Reject it.
	ErrIdempotencyKeyReuse = errors.New("storage: idempotency key reused with different payload")
)

type IdempotencyStatus string

const (
	IdemInFlight  IdempotencyStatus = "in_flight"
	IdemCompleted IdempotencyStatus = "completed"
	IdemFailed    IdempotencyStatus = "failed"
)

// IdempotencyRecord is the persisted row. RequestHash lets us detect key reuse
// with a mismatched body; Response caches the outcome for replay.
type IdempotencyRecord struct {
	Key         string // unique-constrained
	RequestHash string
	Status      IdempotencyStatus
	Response    []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time // keys are reapable; retention is a tunable window
}

type IdempotencyStore interface {
	// Reserve is called at the START of a mutating op, inside the op's tx.
	//   - reserved=true: this is the first sighting; proceed with the work and
	//     call Complete before commit.
	//   - reserved=false + record.Status==Completed: return ErrIdempotentReplay
	//     and hand back record.Response.
	//   - reserved=false + record.Status==InFlight: a concurrent or crashed
	//     attempt holds it; caller decides to wait/retry or let the reconciler
	//     finish it.
	// A RequestHash mismatch returns ErrIdempotencyKeyReuse.
	Reserve(ctx context.Context, w Writer, key, requestHash string) (record IdempotencyRecord, reserved bool, err error)

	// Complete records the terminal outcome in the same tx as the work, so the
	// reservation and the effect commit atomically.
	Complete(ctx context.Context, w Writer, key string, status IdempotencyStatus, response []byte) error
}

// ---------------------------------------------------------------------------
// 3. Durable state machines
//
// The unit of recoverable work is a row with an explicit State, not a value
// living in a goroutine. Restart scans for non-terminal rows and drives them
// forward/back. Transitions are optimistic (version-guarded), so two workers
// can't both advance the same resource.
// ---------------------------------------------------------------------------

type State string

// StatefulResource is implemented by any resource whose lifecycle must survive
// a crash. Version drives the optimistic transition; PublicId identifies it.
type StatefulResource interface {
	GetPublicId() string
	GetState() State
	GetVersion() uint32
}

// Transition is an allowed edge. Terminal states have no outgoing edges and are
// skipped by the reconciler.
type Transition struct {
	From State
	To   State
}

// StateModel is the static description of a resource type's lifecycle —
// typically a package-level var. It answers "is this move legal" without
// touching the DB.
type StateModel interface {
	CanTransition(from, to State) bool
	IsTerminal(State) bool
	// NonTerminal lists states the reconciler should sweep for stuck work.
	NonTerminal() []State
}

// StateMachine performs a guarded transition. It updates the state column with
// WithVersion(current) so a concurrent advance loses (zero rows => ErrStaleState),
// and — critically — enqueues any resulting outbox effect in the SAME tx.
type StateMachine interface {
	Transition(ctx context.Context, w Writer, r StatefulResource, to State, effects ...OutboxEntry) error
}

var (
	ErrStaleState        = errors.New("storage: resource changed under us (stale version)")
	ErrIllegalTransition = errors.New("storage: illegal state transition")
)

// ---------------------------------------------------------------------------
// 4. Transactional outbox (the anti-dual-write mechanism)
//
// Every cross-boundary effect is written as a row in the SAME tx as the state
// change — one atomic write, never two independent ones. A separate relay
// drains unsent rows and publishes them at-least-once; consumers must be
// idempotent (hence the dedup id). This is the same shape as the oplog we
// discussed — the oplog IS an outbox.
// ---------------------------------------------------------------------------

type OutboxStatus string

const (
	OutboxPending   OutboxStatus = "pending"
	OutboxPublished OutboxStatus = "published"
	OutboxDead      OutboxStatus = "dead" // exceeded max attempts -> DLQ / alert
)

type OutboxEntry struct {
	// DedupID is stable across relay retries so consumers can discard duplicates.
	DedupID     string
	Aggregate   string // e.g. resource type, for ordering/partitioning
	AggregateID string // preserves per-aggregate order on the wire
	Payload     []byte
	CreatedAt   time.Time
	Status      OutboxStatus
	Attempts    int
}

// Outbox is the write side, always called inside the business tx.
type Outbox interface {
	Enqueue(ctx context.Context, w Writer, entries ...OutboxEntry) error
}

// Publisher is the actual sink (Kafka, NATS, another service). Wrap calls in a
// CircuitBreaker. Publish must be safe to call again after a partial/ambiguous
// send — dedup happens downstream via DedupID.
type Publisher interface {
	Publish(ctx context.Context, entries []OutboxEntry) error
}

// OutboxRelay runs as a background loop (or CDC tail). On restart it simply
// continues: read pending -> publish -> mark published. Marking published is a
// separate small tx AFTER a successful publish, so a crash between publish and
// mark causes a re-publish (at-least-once), never a lost event.
type OutboxRelay interface {
	// Drain publishes one batch; returns the number published. Run it on a
	// ticker, or trigger from LISTEN/NOTIFY for low latency.
	Drain(ctx context.Context, batch int) (published int, err error)
}

// ---------------------------------------------------------------------------
// 5. Reconciler (level-triggered recovery)
//
// The crash-recovery workhorse. It doesn't depend on any event firing: each
// pass finds resources in non-terminal states, or effects still pending, and
// drives them to completion. This subsumes "resume in-flight work on restart"
// and "clean up orphans" — a missed edge just gets caught next sweep.
// ---------------------------------------------------------------------------

type Reconciler interface {
	// ReconcileOnce sweeps once (idempotent, safe to run concurrently on
	// multiple nodes if each transition is version-guarded).
	ReconcileOnce(ctx context.Context) (Progress, error)
	// Run loops ReconcileOnce on an interval until ctx is cancelled.
	Run(ctx context.Context, every time.Duration) error
}

type Progress struct {
	Swept       int
	Advanced    int
	Compensated int
	StillStuck  int
}

// Compensator handles resources that must be rolled BACK rather than forward
// (a saga step whose successors can't complete). Only usable where the earlier
// committed steps are reversible; where they aren't, forward-recovery is the
// only option and the state model must guarantee it can always complete.
type Compensator interface {
	Compensate(ctx context.Context, w Writer, r StatefulResource) error
}

// ---------------------------------------------------------------------------
// 6. Fenced sequencer (for the Merkle/oplog ordering point)
//
// Log-index assignment is a single serialization point. After a failover a
// revived "zombie" former leader must NOT keep assigning indices, or it double-
// assigns and corrupts the very ordering the Merkle tree depends on. A fencing
// token (monotonic, checked on every privileged write) makes stale leaders
// fail closed.
// ---------------------------------------------------------------------------

type FencingToken uint64

type Sequencer interface {
	// Next returns the next monotonic index AND the fencing token under which it
	// was issued. Persisting the leaf must reject any token older than the one
	// already recorded (fail closed on a stale leader).
	Next(ctx context.Context, w Writer) (index uint64, token FencingToken, err error)
}

var ErrFenced = errors.New("storage: stale fencing token — no longer leader")

// ---------------------------------------------------------------------------
// Wiring example: one mutating operation, end to end.
//
// This is the shape every state-changing API handler takes. Idempotency
// reservation, the state transition, and the outbox effect all commit in ONE
// transaction; publishing and reconciliation happen out of band.
// ---------------------------------------------------------------------------

type Deps struct {
	W      Writer
	Idem   IdempotencyStore
	SM     StateMachine
	Policy RetryPolicy
}

// Execute is illustrative, not load-bearing — it shows the composition.
func (d Deps) Execute(
	ctx context.Context,
	idemKey, reqHash string,
	r StatefulResource,
	to State,
	effect OutboxEntry,
) ([]byte, error) {
	var response []byte

	_, err := d.W.DoTx(ctx, d.Policy, func(rd Reader, w Writer) error {
		// 1. Reserve idempotency key (same tx as the work).
		rec, reserved, err := d.Idem.Reserve(ctx, w, idemKey, reqHash)
		if err != nil {
			return err // includes ErrIdempotencyKeyReuse
		}
		if !reserved && rec.Status == IdemCompleted {
			response = rec.Response
			return ErrIdempotentReplay // caller returns cached response, not an error
		}

		// 2. Guarded state transition + 3. outbox effect, atomically.
		//    Transition applies WithVersion(r) internally and Enqueues the effect
		//    in this same tx, so there is exactly one write to the world.
		if err := d.SM.Transition(ctx, w, r, to, effect); err != nil {
			return err // ErrStaleState -> DoTx retries per policy.Retryable
		}

		// 4. Record terminal outcome in the same tx.
		return d.Idem.Complete(ctx, w, idemKey, IdemCompleted, response)
	})

	if errors.Is(err, ErrIdempotentReplay) {
		return response, nil // safe replay: the prior commit already did the work
	}
	if err != nil {
		return nil, err
	}
	return response, nil
}
