# Robustness in a Distributed GORM-Based Storage Layer
## Failure Modes and Mitigation Patterns

This document summarizes the failure modes that arise in a cloud-native distributed
application built on a Boundary-style `Reader`/`Writer` db layer (GORM over
Postgres) with an oplog, and the design patterns that mitigate each one.

The governing principle throughout: **the database is the single source of truth;
everything else is derived and reconcilable.** Most mitigations are a direct
consequence of refusing to let any other component hold authoritative state.

Prose sections below describe each issue and its mitigation and reference a
worked code example by number; all code is collected in
[Code Examples](#code-examples) at the end.

---

## Summary

| # | Failure mode | Mitigation pattern(s) | Example |
|---|---|---|---|
| 1 | Dual-write inconsistency | Transactional outbox (same-tx write) | Ex. 4, Ex. 7 |
| 2 | Lost update / write skew | Optimistic locking; single-statement atomic write; pessimistic lock | Ex. 2 |
| 3 | Ambiguous commit (unknown outcome) | Idempotency key + retryable operation | Ex. 3, Ex. 7 |
| 4 | Duplicate processing (at-least-once) | Idempotent consumer + dedup id | Ex. 3, Ex. 4 |
| 5 | Orphaned / partially-completed work | Durable state machine + level-triggered reconciler; compensation | Ex. 5 |
| 6 | Held locks after app crash | Idle-in-transaction & statement timeouts | Ex. 9 |
| 7 | Lost in-memory derived state | Persist compact state + rebuild on restart | Ex. 5 |
| 8 | Failover data-loss window | Deliberate durability knobs (sync commit / standbys) | Ex. 9 |
| 9 | Split-brain / zombie leader | Fencing token + lease | Ex. 6 |
| 10 | Network partition | Explicit CP-vs-AP choice + reconciliation | — |
| 11 | Retry storm / thundering herd | Bounded retries + backoff + jitter + circuit breaker | Ex. 1 |
| 12 | Gray failure (degraded, not dead) | Work-probing health checks + timeouts + breaker | Ex. 1 |
| 13 | Replication lag / stale read | Read-your-writes routing (LSN wait) | Ex. 8 |
| 14 | Migration seeding race | Idempotent seed migration under advisory lock | Ex. 10 |

---

## A. Write-path consistency

### 1. Dual-write inconsistency

A single logical operation mutates the DB **and** performs a second effect — publish
an event, call another service, update a cache. The two writes are not atomic, so a
crash between them leaves the system disagreeing with itself: the row is committed but
the event never fires, or the event fires but the row rolls back.

**Mitigation — Transactional Outbox.** Write the cross-boundary effect as a row in the
*same transaction* as the state change, so there is exactly one write. A separate relay
drains the outbox and publishes asynchronously. Boundary's oplog is precisely this: the
oplog entry is written under the same transaction (and serialized by the ticket), making
it a transactional outbox rather than an independent second write. *(see Example 4, and
the end-to-end composition in Example 7)*

### 2. Lost update / write skew

Two writers read the same row (or the same invariant across rows), each computes from the
stale value, and both write — the second silently clobbers the first, or a multi-row
invariant (capacity, "at least one admin") is violated even though each writer was
individually valid. At `READ COMMITTED` neither is prevented.

**Mitigation — choose per operation:** (a) **optimistic locking** via a `version` column
and a compare-and-swap update, best under low contention and for API read-edit-write with
think time; (b) a **single-statement atomic write** (`UPDATE ... SET qty = qty - 1 WHERE
qty >= 1`) that eliminates the read-modify-write gap entirely; (c) **pessimistic
`SELECT ... FOR UPDATE`** under high contention where optimistic retries would thrash; or
(d) raise to `SERIALIZABLE` and retry. Boundary uses (a) both for resource rows and, via a
separate proxy row, for its oplog ticket. *(see Example 2)*

### 3. Ambiguous commit (indeterminate outcome)

You send `COMMIT` (or any cross-network call) and the connection dies before the ack
returns. The write may or may not have landed and **you cannot tell**. A timeout never
means "didn't happen."

**Mitigation — Idempotency key + retryable operation.** Every mutating operation carries a
client-supplied key under a unique constraint; the first attempt reserves it in the same
transaction as the work, and a replay either no-ops with the cached result or completes an
interrupted attempt. This makes "retry blindly" safe, which is the only sound response to
an unknown outcome. *(see Example 3, composed in Example 7)*

**Idempotency in practice**: Dedicated DB tables hold the UUIDv4 idempotency key with a state (pending, complete, failed). Sharding of the tables should configurable (ideally per-domain, but the idempotency interface should allow sharding by any string/domain --> eg. one "idem_key_creation" table, another "idem_key_transform", or a more general sharding "idem_keymanagement").

### 4. Duplicate processing (at-least-once delivery)

Retries — from your own `DoTx`, a client, or a message broker's redelivery — apply an
effect twice. At-least-once is the delivery norm; exactly-once exists only if you build it.

**Mitigation — Idempotent consumer + dedup id.** Each outbox entry carries a stable
`DedupID`; consumers discard already-seen ids. Marking an outbox row published happens
*after* a successful publish, so a crash re-publishes (at-least-once) rather than dropping —
duplicates are absorbed downstream. *(see Example 3 for the producer-side key, Example 4 for
the dedup id)*

---

## B. Failure and recovery

### 5. Orphaned / partially-completed work

The application crashes mid-operation: step 1 committed, step 2 never ran; a resource is
created but its follow-on provisioning is lost; half a saga executed.

**Mitigation — Durable state machine + level-triggered reconciler.** Model each operation
as a row with an explicit `status` column (`pending → provisioning → active`), never as
state living in a goroutine. On restart, and continuously thereafter, a reconciler sweeps
rows in non-terminal states and drives them forward (or, where earlier steps are reversible,
runs **compensation** backward). This is level-triggered: a missed edge is caught on the
next pass, so it is crash-tolerant by construction — the same pattern as a Kubernetes
controller. *(see Example 5)*

### 6. Held locks after application crash

Postgres does not immediately know the client died. Until TCP keepalives or a timeout fire,
the abandoned transaction keeps its locks and snapshot, blocking other writers and
accumulating bloat.

**Mitigation — Timeouts as configuration.** Set `idle_in_transaction_session_timeout` and
`statement_timeout`, and enable pool health checks so dead connections are reaped. These are
deployment knobs, not application code, but they are load-bearing for robustness.
*(see Example 9)*

### 7. Lost in-memory derived state

Anything not persisted evaporates on crash — caches, and specifically the Merkle
peak-stack and the log sequence high-water mark. Rebuilding from scratch may mean rescanning
the entire log.

**Mitigation — Persist compact state + rebuild on restart.** Persist the O(log n) peak set
and sequence position, and write it in the *same transaction* as the leaf it summarizes so
the tree and the log can never disagree. On restart the reconciler rebuilds derived state
from the persisted checkpoint and verifies the chain head. *(see Example 5, which restores
derived state during reconciliation)*

### 8. Failover data-loss window

Under asynchronous replication, a primary crash loses every transaction the standby had not
yet received: **the data-loss window equals the replication lag at the instant of the
crash.** With `synchronous_commit=off`, even acknowledged commits can vanish.

**Mitigation — Deliberate durability knobs.** Choose `synchronous_commit`, synchronous vs.
asynchronous standbys, and the sync standby count consciously — they *are* your data-loss and
latency windows, and the defaults are throughput-biased. After failover, fence the old
primary (see #9) before readmitting it. *(see Example 9)*

---

## C. Coordination and distribution

### 9. Split-brain / zombie leader

A partition (or a slow pause and revival) leaves two nodes believing they are primary/leader.
Both accept privileged writes and histories diverge. This is acute for a log sequencer: a
revived former leader that keeps assigning indices double-assigns them and corrupts the
ordering the Merkle tree depends on.

**Mitigation — Fencing token + lease.** Leadership issues a monotonically increasing token;
every privileged write records and checks it, and any write bearing a stale token fails
closed. A revived zombie cannot act because its token is old. *(see Example 6)*

### 10. Network partition (CAP)

Both sides are alive but cannot communicate; each may progress independently.

**Mitigation — Explicit CP-vs-AP choice.** Decide per subsystem: a strongly-consistent store
refuses writes on the minority side (sacrificing availability) to avoid divergence; an
available store accepts them and *owes* a reconciliation/merge strategy afterward. The wrong
outcome is choosing implicitly. *(no code example — this is an architectural decision, though
the fencing token in Example 6 is how the CP choice is enforced for the sequencer)*

### 11. Retry storm / thundering herd

A partial failure triggers retries that amplify load and turn a local hiccup into a total
outage; uncoordinated retries synchronize into waves.

**Mitigation — Bounded retries + exponential backoff + jitter + circuit breaker.** Cap the
attempts, back off exponentially, and add **randomized jitter** to break synchronization; put
a circuit breaker at each dependency edge so a struggling downstream gets relief instead of a
pile-on. This is what `DoTx`'s retry loop and the surrounding breaker provide. *(see Example 1)*

### 12. Gray failure (degraded, not dead)

A node is slow or dropping work but still passes naive liveness checks — worse than a clean
crash, because the rest of the system keeps routing to it.

**Mitigation — Work-probing health checks + timeouts + breaker.** Health checks must exercise
real work (a query round-trip), not just "is the port open"; per-call timeouts bound the
damage; the circuit breaker trips on elevated latency/error rate, not only on hard failures.
*(see Example 1 for the breaker and timeout wiring)*

---

## D. Stateful reads and bootstrap

### 13. Replication lag / stale read

A write commits on the primary; the next request hits a read replica that has not yet caught
up, so the writer cannot see its own write (read-your-writes broken) or a reader observes
state going backward.

**Mitigation — Read-your-writes routing.** After a write, either route that session's reads
to the primary, or capture the write's LSN and have the reader wait for the chosen replica to
reach it before querying. *(see Example 8)*

### 14. Migration seeding race (un-seeded proxy lock)

The oplog ticket is a proxy lock row that must **already exist and be committed** before any
request reads its version — you cannot optimistically version-lock a row that does not exist,
and two nodes racing to lazily create it reintroduce the very race the ticket was meant to
remove.

**Mitigation — Idempotent seed migration under the migration advisory lock.** Insert the
bootstrap rows (ticket rows, reference data) as a versioned migration that runs once at
deploy, in its own committed transaction, guarded by the schema manager's Postgres advisory
lock so N replicas seed exactly once. Make the insert idempotent
(`INSERT ... ON CONFLICT DO NOTHING`) so re-runs are safe. *(see Example 10)*

---

## Code Examples

All snippets compose onto the `Reader`/`Writer` layer and use the option/retry types from the
storage-layer sketch. They are illustrative, not a compilable package.

### Example 1 — Bounded retry with full jitter + circuit breaker

Mitigates: **#11 retry storm**, **#12 gray failure**.

```go
// FullJitterBackoff spreads retries across a widening window so concurrent
// clients do not synchronize into a thundering herd.
type FullJitterBackoff struct {
	Base time.Duration // e.g. 5ms
	Max  time.Duration // cap, e.g. 2s
}

func (b FullJitterBackoff) Duration(attempt uint) time.Duration {
	backoff := b.Base << attempt // base * 2^attempt
	if backoff > b.Max || backoff <= 0 {
		backoff = b.Max
	}
	return time.Duration(rand.Int63n(int64(backoff))) // full jitter: rand(0, backoff)
}

// RetryPolicy: cap + backoff + a classifier for *which* errors are retryable
// (stale version / ticket-already-redeemed at READ COMMITTED; add 40001 at
// SERIALIZABLE).
policy := RetryPolicy{
	MaxRetries: 10,
	Backoff:    FullJitterBackoff{Base: 5 * time.Millisecond, Max: 2 * time.Second},
	Retryable: func(err error) bool {
		return errors.Is(err, ErrStaleState) || errors.Is(err, ErrTicketRedeemed)
	},
}

// A breaker guards the external dependency so a degraded downstream fails fast.
func publishGuarded(ctx context.Context, cb CircuitBreaker, p Publisher, batch []OutboxEntry) error {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond) // bound gray failure
	defer cancel()
	return cb.Do(ctx, func(ctx context.Context) error { return p.Publish(ctx, batch) })
}
```

### Example 2 — Optimistic locking (version-guarded compare-and-swap)

Mitigates: **#2 lost update / write skew**. Mirrors Boundary's ticket `Redeem`.

```go
// Update only succeeds if the row is still at the version we read; zero rows
// affected means someone changed it under us -> retryable stale write.
func advanceVersion(ctx context.Context, w Writer, r StatefulResource, next State) error {
	current := r.GetVersion()
	rows, err := w.Update(ctx, r,
		[]string{"State", "Version"}, // field mask: write only these
		nil,
		WithVersion(&current), // WHERE version = current
	)
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrStaleState // -> DoTx retries per policy.Retryable
	}
	return nil
}

// Alternative for a hot single row: skip the read-modify-write entirely.
//   UPDATE inventory SET qty = qty - 1 WHERE sku = $1 AND qty >= 1
// One atomic statement, no version needed, no lost update possible.
```

### Example 3 — Idempotency key: reserve then complete

Mitigates: **#3 ambiguous commit**, **#4 duplicate processing** (producer side).

```go
// Called at the START of a mutating op, inside the op's own transaction.
func withIdempotency(
	ctx context.Context, w Writer, idem IdempotencyStore,
	key, reqHash string, do func() ([]byte, error),
) ([]byte, error) {
	rec, reserved, err := idem.Reserve(ctx, w, key, reqHash)
	switch {
	case errors.Is(err, ErrIdempotencyKeyReuse):
		return nil, err // same key, different body -> reject
	case err != nil:
		return nil, err
	case !reserved && rec.Status == IdemCompleted:
		return rec.Response, ErrIdempotentReplay // cached outcome; safe replay
	}
	resp, err := do() // first sighting: perform the work in this same tx
	if err != nil {
		return nil, err
	}
	return resp, idem.Complete(ctx, w, key, IdemCompleted, resp)
}
```

### Example 4 — Transactional outbox: enqueue in-tx, relay at-least-once

Mitigates: **#1 dual-write**, **#4 duplicate delivery** (dedup id).

```go
// PRODUCER: the effect is enqueued in the SAME tx as the state change, so there
// is exactly one write to the world — never a dual write.
func placeOrder(ctx context.Context, w Writer, outbox Outbox, o *Order) error {
	if err := w.Create(ctx, o); err != nil {
		return err
	}
	return outbox.Enqueue(ctx, w, OutboxEntry{
		DedupID:     o.ID,          // stable across relay retries
		Aggregate:   "order",
		AggregateID: o.ID,          // preserves per-aggregate order on the wire
		Payload:     mustJSON(OrderPlaced{ID: o.ID}),
		Status:      OutboxPending,
	})
}

// RELAY: runs as a background loop. Marking published happens in a SEPARATE tx
// AFTER a successful publish -> a crash re-publishes (at-least-once), never drops.
func (r *relay) Drain(ctx context.Context, batch int) (int, error) {
	var pending []OutboxEntry
	if err := r.reader.SearchWhere(ctx, &pending,
		"status = ?", []any{OutboxPending}, WithLimit(batch), WithOrder("created_at asc"),
	); err != nil {
		return 0, err
	}
	if err := publishGuarded(ctx, r.breaker, r.pub, pending); err != nil {
		return 0, err // left pending; retried next tick
	}
	for i := range pending {
		pending[i].Status = OutboxPublished
	}
	_, err := r.writer.DoTx(ctx, r.policy, func(_ Reader, w Writer) error {
		return w.Update(ctx, &pending, []string{"Status"}, nil).Err()
	})
	return len(pending), err
}
```

### Example 5 — Durable state machine + level-triggered reconciler

Mitigates: **#5 orphaned/partial work**, **#7 lost derived state**.

```go
// One reconciliation pass: find work stuck in non-terminal states and drive it
// to completion. Idempotent and safe to run on every node (each transition is
// version-guarded, so only one wins).
func (rc *reconciler) ReconcileOnce(ctx context.Context) (Progress, error) {
	var p Progress
	for _, s := range rc.model.NonTerminal() {
		var stuck []Resource
		if err := rc.reader.SearchWhere(ctx, &stuck,
			"state = ? AND updated_at < ?", []any{s, time.Now().Add(-rc.grace)},
		); err != nil {
			return p, err
		}
		for i := range stuck {
			p.Swept++
			_, err := rc.writer.DoTx(ctx, rc.policy, func(_ Reader, w Writer) error {
				return rc.driveForward(ctx, w, &stuck[i]) // guarded transition + outbox effect
			})
			switch {
			case err == nil:
				p.Advanced++
			case errors.Is(err, ErrStaleState):
				// another node advanced it; fine
			default:
				p.StillStuck++
			}
		}
	}
	// Rebuild derived in-memory state (Merkle peaks, high-water mark) from the
	// persisted checkpoint, so a crash does not force a full rescan.
	return p, rc.restoreDerivedState(ctx)
}
```

### Example 6 — Fenced sequencer (defeats the zombie leader)

Mitigates: **#9 split-brain / zombie leader** (and enforces the CP choice in **#10**).

```go
// Next issues a monotonic index AND the fencing token it was issued under.
// Persisting anything under an OLDER token than the row already records must
// fail closed — a revived former leader cannot double-assign indices.
func (s *sequencer) Next(ctx context.Context, w Writer) (uint64, FencingToken, error) {
	var cur seqRow
	if err := w.LookupById(ctx, &cur); err != nil {
		return 0, 0, err
	}
	if s.myToken < cur.Token {
		return 0, 0, ErrFenced // we are no longer the leader
	}
	cur.Index++
	cur.Token = s.myToken
	rows, err := w.Update(ctx, &cur, []string{"Index", "Token"}, nil, WithVersion(&cur.Version))
	if err != nil {
		return 0, 0, err
	}
	if rows != 1 {
		return 0, 0, ErrStaleState // concurrent bump; retry
	}
	return cur.Index, s.myToken, nil
}
```

### Example 7 — End-to-end composition (one operation, one transaction)

Mitigates: **#1**, **#2**, **#3** together — the shape every mutating handler takes.

```go
func (d Deps) Execute(
	ctx context.Context, idemKey, reqHash string,
	r StatefulResource, to State, effect OutboxEntry,
) ([]byte, error) {
	var response []byte
	_, err := d.W.DoTx(ctx, d.Policy, func(_ Reader, w Writer) error {
		// (#3) reserve idempotency key in the same tx
		resp, err := withIdempotency(ctx, w, d.Idem, idemKey, reqHash, func() ([]byte, error) {
			// (#2) version-guarded transition + (#1) outbox effect, atomically
			return nil, d.SM.Transition(ctx, w, r, to, effect)
		})
		response = resp
		return err
	})
	if errors.Is(err, ErrIdempotentReplay) {
		return response, nil // safe replay of an already-committed operation
	}
	return response, err
}
```

### Example 8 — Read-your-writes via LSN wait

Mitigates: **#13 stale read**.

```go
// After a write, capture the commit LSN; before a follow-up read on a replica,
// wait until that replica has replayed past it (bounded), else fall back to primary.
func (p *pool) ReadAfterWrite(ctx context.Context, writeLSN string) (Reader, error) {
	replica := p.pickReplica()
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		var replayed string
		if err := replica.QueryRow(ctx,
			`SELECT pg_last_wal_replay_lsn()`).Scan(&replayed); err != nil {
			break
		}
		if lsnGTE(replayed, writeLSN) {
			return replica, nil // replica is caught up past our write
		}
		time.Sleep(5 * time.Millisecond)
	}
	return p.primary(), nil // fall back to primary to guarantee read-your-writes
}
```

### Example 9 — Durability and timeout configuration (deployment knobs)

Mitigates: **#6 held locks**, **#8 failover data-loss window**.

```sql
-- Reap abandoned transactions from a crashed app so their locks release.
ALTER SYSTEM SET idle_in_transaction_session_timeout = '30s';
ALTER SYSTEM SET statement_timeout = '15s';

-- Durability is a deliberate choice: default is durable; do NOT weaken it
-- (synchronous_commit=off) unless the data-loss window is acceptable.
ALTER SYSTEM SET synchronous_commit = 'on';

-- Require a synchronous standby so an acknowledged commit survives primary loss
-- (trades write latency for a zero-lag failover window on that standby).
ALTER SYSTEM SET synchronous_standby_names = 'ANY 1 (standby_a, standby_b)';
```

### Example 10 — Idempotent migration seeding (bootstrap the proxy lock)

Mitigates: **#14 seeding race**. Runs once at deploy under the schema manager's advisory lock.

```sql
-- Seed migration: the oplog_ticket proxy-lock rows MUST exist and be committed
-- before any request calls GetTicket. ON CONFLICT makes re-runs safe. Because
-- the schema manager applies migrations under a Postgres advisory lock, N
-- replicas run this exactly once with no race.
INSERT INTO oplog_ticket (name, version)
VALUES ('default', 1),
       ('auth-method', 1),
       ('target', 1)
ON CONFLICT (name) DO NOTHING;
```

---

*Rule of thumb:* the single most common mistake across all of these is treating a
mitigation for one failure as if it covered another — an optimistic `version` on a
resource does not make delivery reliable, an outbox does not dedup operations, a ticket
does not provide tamper-evidence. Each pattern above is narrow; robustness comes from
composing them, as in Example 7.
