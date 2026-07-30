# The `db` Layer: A Super-GORM Storage Abstraction
## Desirable Functionalities and Options

A specification of the read/write layer built on top of GORM — in the style of
Boundary's `internal/db` package — for a cloud-native distributed application.

### Design principles (the scope contract)

Three rules govern what belongs in this layer:

1. **It abstracts the link between Go data and SQL storage.** It is the single
   choke point through which all persistence flows; nothing else in the app
   touches GORM or the driver directly.
2. **It provides mechanism, not policy.** Every option is a primitive the
   application composes into a robust workflow. The layer never decides *when* to
   retry, *which* invariant to enforce, or *how* to reconcile — it provides the
   `DoTx` loop, the `VetForWrite` hook, the `WithVersion` compare-and-swap.
3. **It contains no application logic and no failure-recovery machinery.** No
   reconcilers, state machines, outbox relays, saga orchestration, or business
   rules. It supplies exactly the primitives that make those *implementable*
   correctly at the application layer — and stops there.

Every feature below is justified by either (a) the data↔SQL abstraction mandate,
or (b) a distributed-robustness property it makes achievable. Where a feature has
an application-side counterpart, the boundary is stated explicitly.

---

## A. Data ↔ SQL abstraction (the core mandate)

**`Reader` / `Writer` interfaces.**
*Property:* decoupling from the ORM and driver; a single, testable, mockable
seam for all data access.
*Scope:* defines CRUD and query primitives (`LookupById`, `LookupWhere`,
`SearchWhere`, `Create`, `Update`, `Delete`, `Query`, `Exec`, `ScanRows`). Hides
GORM session/`*gorm.DB` handling entirely from callers.

**Resource contract (entity interfaces).**
*Property:* uniform handling of every persisted type.
*Scope:* small interfaces the layer requires of stored structs — `TableName()`,
`GetPublicId()`, `GetVersion()` — that form the link between a Go value and its
SQL row. The layer depends on these, not on concrete types.

**Public-ID abstraction.**
*Property:* external identifiers decoupled from physical primary keys; no leaking
of sequence values or row counts.
*Scope:* generation of prefixed public IDs (with a seedable PRNG for
deterministic tests). Identity generation only — not authorization or routing.

**Field-mask writes — `WithFieldMaskPaths`, `WithNullPaths`.**
*Property:* correct partial updates; defends against GORM's zero-value ambiguity
(a `false`/`0`/`""` silently not written, or a full-row overwrite).
*Scope:* the caller declares exactly which columns to set and which to null (the
two sets must be disjoint). The layer translates that to SQL. Maps cleanly onto
protobuf `FieldMask` semantics.

**Parameterized query surface — `WithWhere`, `WithLimit`, `WithOrder`.**
*Property:* safe, injection-free access; predictable result shaping.
*Scope:* structured predicates and a controlled raw escape hatch. The layer owns
parameterization; the app owns the predicate meaning.

---

## B. Transaction mechanics

**`DoTx(ctx, policy, handler)` — retryable transaction wrapper.**
*Property:* atomicity of a unit of work plus safe, bounded retry of transient
failures (serialization aborts, optimistic-lock collisions).
*Scope:* the layer owns the transaction lifecycle and the retry *loop*. The
*policy* — retry count, backoff, and the retryable-error classifier — is
supplied by the caller. **The layer does not decide retry semantics**; it
executes them.

**`WithBackoff` / `RetryPolicy` (bounded + exponential + jitter).**
*Property:* mitigates serialization-failure churn and, via jitter, retry-storm
synchronization (thundering herd).
*Scope:* the layer ships a correct jittered backoff implementation and accepts a
custom one. The classifier (`func(error) bool`) is the app's, built on the
layer's typed errors (§F).

**`WithTxIsolation(level)`.**
*Property:* correctness under concurrency — `READ COMMITTED` by default,
`SERIALIZABLE` for multi-row invariants, `READ ONLY DEFERRABLE` for
conflict-free reports.
*Scope:* mechanism to set the level per transaction. **The choice is the app's**;
the layer only applies it (and must set it before the first statement).

**Nested-transaction / savepoint awareness — `IsTx`, tx reuse.**
*Property:* composability — a repository method works standalone or inside a
caller's larger transaction without double-committing.
*Scope:* detect an active transaction and join it (or open a savepoint) rather
than starting a new one.

**Transaction-consistent time — `Now(ctx)`.**
*Property:* coherent `created_at`/`updated_at` — one timestamp for the whole
transaction, not per-statement drift.
*Scope:* expose the transaction timestamp.

**`WithReadOnly` transaction.**
*Property:* safety (rejects accidental writes) and an optimization/routing signal.
*Scope:* marks the transaction; may inform replica routing (§F).

---

## C. Concurrency-control primitives

**`WithVersion(*uint32)` — optimistic locking (the archetype).**
*Property:* prevents **lost updates**; makes application-level read-modify-write
safe. The update is a compare-and-swap on a version column that increments on
success; zero rows affected signals a stale write.
*Scope:* the layer performs the versioned `UPDATE ... WHERE version = ?` and the
increment, and surfaces the zero-rows outcome as a typed conflict. **Deciding to
retry or surface the conflict is the app's.** This is the mechanism behind every
optimistic pattern discussed (resource updates, oplog tickets, sequencers).

**`WithOnConflict` — upsert / `ON CONFLICT`.**
*Property:* enables **idempotent writes** — the primitive an application uses to
implement idempotency keys and absorb at-least-once duplicates. `DO NOTHING` or
column-scoped `DO UPDATE`.
*Scope:* the layer emits the conflict clause. **The idempotency-key scheme and
its semantics are the app's**; the layer only makes the conflicting insert safe.

**`WithLockForUpdate` — pessimistic locking (`FOR UPDATE`, `SKIP LOCKED`, `NOWAIT`).**
*Property:* serializes high-contention access, and (`SKIP LOCKED`) enables
work-queue claiming without workers queuing behind one another.
*Scope:* the layer emits the locking clause. **When to prefer pessimistic over
optimistic is the app's call** (it's a contention decision).
**NB: Optional, not implemented** 

**Advisory-lock primitive — `WithAdvisoryLock(key)` / `TryLock`.**
*Property:* cross-process mutual exclusion — the building block for
single-runner work and leader-guarded sections.
*Scope:* the layer wraps Postgres advisory locks (session/tx-scoped). **Leader
election and fencing-token protocols are built by the app on top**; the layer
does not implement them.
**NB: Optional, not implemented** 

**`WithReturnRowsAffected`.**
*Property:* necessary to *use* the two options above correctly — detecting the
zero-rows result that means "stale CAS" or "conflict no-op".
*Scope:* expose rows-affected to the caller.

---

## D. Write-safety hooks (validation & lifecycle)

These hooks are the mechanism by which the application attaches its own logic to
a write **transactionally**, without that logic living in the layer.

**`WithVetForWrite` / `VetForWrite` interface.**
*Property:* invariants and normalization enforced at the single write choke
point, so they can't be bypassed by a forgotten call site.
*Scope:* the layer **invokes** an app-supplied `VetForWrite(ctx, op, ...)` before
Create/Update. **The validation rules are the app's**; the layer owns only the
invocation contract.

**`WithBeforeHook` / `WithAfterHook`.**
*Property:* lets the app run an effect in the *same transaction* as a write —
this is how the application implements a transactional **outbox** or an audit
entry without the layer containing outbox logic.
*Scope:* the layer runs the hook inside the write's transaction and rolls it back
atomically on error. **The hook body is the app's.** (The layer provides the
transactional guarantee; it does not know what the hook does.)

**`WithSkipVetForWrite`.**
*Property:* a controlled bypass for trusted system/migration writes.
*Scope:* an explicit, auditable escape hatch — never the default.

---

## E. Audit / change-data-capture wiring (oplog)

The layer provides the *in-transaction write* of audit/CDC records. It does
**not** provide their delivery — that relay is infrastructure/application-level.

**`WithOplog(...)` — write an oplog entry in the mutation's transaction.**
*Property:* a **transactional outbox / audit trail** — the entry commits atomically
with the data change, eliminating the dual-write problem and enabling reliable
(at-least-once) downstream publication.
*Scope:* the layer writes the entry in-tx. **Draining/publishing the oplog is out
of scope** (that's the relay + idempotent consumers the app builds).

**Oplog ticket / aggregate serialization — `GetTicket`, `WithTicket`.**
*Property:* serializes oplog entries per aggregate root (an optimistic lock on the
log stream), giving a well-ordered outbox per aggregate.
*Scope:* the layer manages ticket redemption (versioned, via §C's mechanism) and
surfaces `TicketAlreadyRedeemed` as a typed retryable error. **Ticket rows are
seeded by migration (§G), not created at runtime.**

**`WithOplogWrapper` — envelope encryption of entries.**
*Property:* confidentiality + integrity (AEAD) of audit entries at rest, via
go-kms-wrapping.
*Scope:* the layer wires the wrapper around entry serialization. **Key
management, rotation, and any tamper-evidence chain/Merkle structure are external
concerns**, not the layer's.

---

## F. Observability & operational safety

**Context propagation + `WithQueryTimeout`.**
*Property:* cancellation and deadline budgets; bounds held locks and limits
gray-failure blast radius (`statement_timeout`).
*Scope:* thread `ctx` through every call and support per-call timeouts. (The
DB-side `idle_in_transaction_session_timeout` is deployment config, not the
layer's — but the layer must not swallow cancellation.)

**Typed error taxonomy.**
*Property:* callers branch on **meaning**, not on driver strings — a prerequisite
for `DoTx` classifiers, optimistic-lock retry, and idempotency handling.
*Scope:* the layer **translates** driver/SQLSTATE errors into a stable vocabulary:
`ErrRecordNotFound`, `ErrStaleVersion`, `ErrConflict` (unique violation),
`ErrSerializationFailure` (40001), `ErrTicketAlreadyRedeemed`, `ErrDeadlock`.
This translation is one of the layer's most important jobs.

**`WithDebug` / tracing & logging hooks.**
*Property:* observability of the persistence layer (spans around queries, slow-
query logging) — diagnosing gray failure and contention.
*Scope:* structured, opt-in instrumentation. No business context.

**Connection-pool configuration + change-safe reconnect.**
*Property:* survive failover and reconnects; bound resource consumption.
*Scope:* `MaxOpenConnections`, `MaxIdleConnections`, `ConnMaxLifetime/IdleTime`,
health checks, and a **change-safe connection wrapper** that atomically swaps the
underlying handle so in-flight operations survive a reconnect. (Fencing the old
primary is an ops/app concern, not the layer's.)

**Read/write routing — `WithReadOnly` → replica, primary pinning, LSN-wait helper.**
*Property:* replica offloading and **read-your-writes** consistency after a write.
*Scope:* the layer offers the routing primitives and an LSN-wait helper. **The
policy — when to pin to primary, how long to wait — is the app's.**

---

## G. Schema evolution (companion subsystem)

A sibling of the read/write layer (as in Boundary, where `schema` sits beside
`read_writer`), managing the SQL side of data-shape changes.

**Versioned, ordered migrations with dirty-state tracking.**
*Property:* safe, reproducible schema evolution; a failed migration marks the DB
dirty and halts rather than half-applying.
*Scope:* apply-once semantics, recorded schema version, editions/composition.

**Advisory-lock single-runner.**
*Property:* across N replicas, migrations (and seeding) run exactly once with no
race.
*Scope:* wrap migration application in an advisory lock (the §C primitive, used
internally).

**Idempotent seeding.**
*Property:* bootstrap reference/proxy-lock rows (e.g. oplog tickets) that must
exist and be committed *before* runtime — the precondition that makes runtime
optimistic locking on those rows work.
*Scope:* `INSERT ... ON CONFLICT DO NOTHING` migrations run under the single-runner
lock. Static reference data only — never business data.

**Pre-migration check/repair hooks.**
*Property:* validate assumptions (or repair a known bad state) before a migration
runs.
*Scope:* the layer invokes app-supplied hooks; it doesn't contain the checks.

---

## What is explicitly OUT of scope

The layer stops at the primitive. It provides the mechanism; the application
composes the robust behavior. In particular, the layer does **not** contain:

| Application-level concern | What the layer provides instead |
|---|---|
| Reconcilers / level-triggered recovery loops | `SearchWhere` by state + `WithVersion` transitions |
| Durable state machines | a `version` column + field-mask updates |
| Outbox **relay** / publisher / consumers | in-tx oplog/outbox **write** + after-hooks |
| Saga orchestration & compensation | atomic transactions + typed errors |
| Retry **policy** (counts, which errors, breaker) | the `DoTx` loop + jittered backoff + typed errors |
| Business **validation rules** | the `VetForWrite` **hook** |
| Idempotency-**key** design & storage | `WithOnConflict` + `ErrConflict` |
| Leader election / fencing tokens | advisory-lock + `WithVersion` primitives |
| Isolation-level **choice** per operation | `WithTxIsolation` to set it |
| Circuit breakers on external dependencies | (none — infra/app concern) |
| Tamper-evidence (hash chain / Merkle / anchoring) | `WithOplogWrapper` for at-rest AEAD only |

---

### Summary

The layer earns the name "super-GORM" by doing two things well: **abstracting
data↔SQL** (Group A) so the application never touches the ORM directly, and
**exposing the exact primitives** — optimistic locking (`WithVersion`), idempotent
upsert (`WithOnConflict`), atomic transactional hooks (`WithBeforeHook`/
`WithAfterHook`), retryable transactions (`DoTx`), a typed error vocabulary, and
in-tx audit writes (`WithOplog`) — that a distributed application needs to build
robustness on top. It makes the robust workflows *possible and correct*; it does
not implement them. That boundary is the design.
