# Robust Persistent Storage for a Distributed Application

A design set for a cloud-native distributed application in Go, built on a
Boundary-style `db` layer over GORM and Postgres. It works through the failure
modes distributed systems actually hit, the patterns that mitigate them, the
primitive layer those patterns are built on, and a worked domain example
(citius-server key creation across HSM / external-KMS / in-software backends).

The whole set rests on four axioms. Everything else is a consequence of them.

1. **The database is the single source of truth.** Every other component —
   caches, in-memory state, external resources — is *derived* and *reconcilable*.
   Nothing else holds authoritative state.
2. **Never dual-write.** A logical operation performs exactly one write to the
   world; any cross-boundary effect is written in the *same transaction* (the
   outbox), never as an independent second write.
3. **Mechanism, not policy.** The `db` layer provides primitives — optimistic
   locking, idempotent upsert, retryable transactions, atomic hooks. The
   application composes them into robust behavior. The layer never implements the
   behavior itself.
4. **Restart reconciles; it never assumes.** Operations are durable state
   machines. On restart, and continuously, a level-triggered reconciler drives
   in-flight work to completion — a missed event is caught on the next pass.

---

## Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│  Orchestrators (use case)  KeyOrchestrator · workflow across           │
│  provider_create.go        aggregates + external systems, owns         │
│                            the tx/retry boundary (DoTx)                │
├────────────────────────────────────────────────────────────────────────┤
│  Domain repositories       KeyRepository · PolicyRepository ·          │
│  (one per aggregate root)  single-aggregate persistence, the           │
│                            mandatory options (WithVersion),            │
│                            named queries, domain↔row mapping           │
├────────────────────────────────────────────────────────────────────────┤
│  Robustness toolkit        idempotency store · outbox · durable        │
│  robust.go                 state machine · reconciler · fenced         │
│  (shared building blocks)  sequencer — used by the two above           │
├────────────────────────────────────────────────────────────────────────┤
│  db layer  (super-GORM)    WithVersion · WithOnConflict · DoTx ·       │
│  gorm-layer-spec.md        before/after hooks · typed errors ·         │
│                            WithOplog · advisory locks · schema         │
├────────────────────────────────────────────────────────────────────────┤
│                            GORM   →   database/sql   →   PostgreSQL    │
└────────────────────────────────────────────────────────────────────────┘

  distributed-failure-modes.md  ──  cross-cuts every layer:
                                    the "why" — each threat mapped to its pattern
```

Each layer depends only on the one beneath it. The `db` layer knows nothing of
key orchestration; the robustness patterns know nothing of cryptography; the
domain application knows nothing of GORM. That directionality is what keeps the
`db` layer a reusable *super-GORM* rather than an application framework.

### Orchestrators and repositories

The domain splits across two roles with a clean division of responsibility:

- **Orchestrators own the workflow.** A `KeyOrchestrator` sequences a use case
  across aggregates and external systems (provider calls, the `PENDING → ACTIVE`
  state machine, the crash-recovery strategy), and it **owns the transaction and
  retry boundary** — it opens the `DoTx` and passes the tx-scoped `db.Writer`
  down.
- **Repositories own persistence of a single aggregate root.** A `KeyRepository`
  is the *only* place that names the `Key` table, encapsulates its query
  vocabulary (`FindByCorrelation`, `ListPending`), maps domain↔row, and — most
  importantly — encodes the **mandatory options** so no caller can forget them:
  every `Key` write carries `WithVersion`, every idempotent insert
  `WithOnConflict`. This is the choke point that makes the optimistic-locking
  discipline structurally true rather than a convention.

Repositories **enlist in the orchestrator's transaction** (they take the
`db.Writer` as a parameter rather than opening their own), which is what lets one
`DoTx` commit a `Key` write, an idempotency reservation, and an outbox row
atomically. One repository per aggregate root — not per table; child rows are
persisted through their root. Repositories earn their place here because `Key`
has real invariants (a version, a state machine, correlation lookup); over a
`db` layer this strong, a repository that only forwards calls would be pure
ceremony, so they exist to add aggregate-specific behavior, not to wrap the ORM.

---

## The documents (reading order)

**1. [[distributed-failure-modes]] — start here (the "why").**
A catalog of fourteen failure modes — dual-write inconsistency, ambiguous commit,
lost updates, split-brain, retry storms, stale reads, seeding races, and more —
each mapped to the design pattern that mitigates it, with references to worked
code. Read this first to understand the threat model the rest of the set answers.

**2. [[gorm-layer-spec]] — the primitive layer (the foundation).**
The specification of the super-GORM `db` layer: every desirable option
(`WithVersion`, `WithOnConflict`, `DoTx`, `WithVetForWrite`, before/after hooks,
`WithOplog`, the typed error taxonomy, advisory locks, schema/migration
management), each stated as the *property it achieves* and its *scope boundary*.
The closing table names, for every application-level concern, the primitive the
layer provides instead. This is the contract everything above is built on.

**3. [[robust.go]] — the composed patterns (the mechanism in Go).**
Interface sketches for the robustness building blocks that sit on the `db`
layer: the idempotency store, the transactional outbox and its relay, the durable
state machine, the level-triggered reconciler, the fenced sequencer, and a
jittered retry policy with a circuit breaker. The wiring example at the bottom
shows the invariant that ties them together — idempotency reservation, a
version-guarded state transition, and the outbox effect all committing in a
single `DoTx`.

**4. [[provider_create.go]] — the domain application (it all comes together).**
The citius-server key-creation flow. A `Provider` interface whose single
predicate — does the backend externalize its key material? — selects between two
crash-recovery strategies: an atomic generate-and-persist transaction for the
in-software provider (crash before commit → regenerate, no orphan), versus
intent-first provisioning with correlation-tagged reconciliation for external
KMS / HSM (crash → adopt the orphan forward, or compensate per the backend's
deletion cost).

**5. [[example-transform-operation-requirements]] – concurrency and consistency challenges of a transform key operation**

---

## How one write flows through the layers

A `CreateKey` request against an external KMS, tracing top to bottom:

1. **Domain (`provider_create.go`).** The `KeyOrchestrator` commits a
   `PENDING_PROVISION` intent *before* calling the provider, stamping a
   correlation id the backend resource will carry.
2. **Patterns (`robust.go`).** The intent write reserves an idempotency key (so a
   client retry is safe) and — on the eventual success — flips `PENDING → ACTIVE`
   as a durable state-machine transition. If the process crashes, the reconciler
   later queries the provider by correlation id and adopts or retries.
3. **`db` layer (`gorm-layer-spec.md`).** The transition is a `WithVersion`
   compare-and-swap inside `DoTx`; a stale version surfaces as a typed
   `ErrStaleVersion` and is retried per the caller's policy. The idempotency
   reservation uses `WithOnConflict`.
4. **GORM → Postgres.** One transaction, atomically committed.

The dual-write problem never arises, because the only external resource is
correlation-tagged and reconciled against — never written blindly alongside the
DB.

---

## Cross-reference: threat → primitive → pattern

| Failure mode | `db`-layer primitive | Composed pattern |
|---|---|---|
| Lost update / write skew | `WithVersion` (CAS) | version-guarded transition |
| Dual-write inconsistency | `WithOplog` / after-hook (in-tx) | transactional outbox |
| Ambiguous commit | `WithOnConflict` + `ErrConflict` | idempotency key |
| Duplicate delivery | typed errors + dedup column | idempotent consumer |
| Orphaned / partial work | `SearchWhere` + `WithVersion` | durable state machine + reconciler |
| Retry storm | `DoTx` loop + jittered backoff | bounded retry + circuit breaker |
| Split-brain / zombie leader | advisory lock + `WithVersion` | fencing token |
| Stale read | read-routing + LSN-wait helper | read-your-writes |
| Seeding race | idempotent migration + advisory lock | seed-before-runtime |
| External-resource orphan | (n/a — above the DB) | intent-first + correlation reconcile |

Read left to right: the `db` layer supplies the mechanism, the application
composes the pattern. The layer makes the robust workflow *possible and correct*;
it never implements the workflow.

---

## The spine: mechanism versus policy

The single decision that shapes the entire set is where the `db` layer stops.
`DoTx` owns the retry *loop* but not the retry *policy*; `WithVersion` performs
the compare-and-swap but does not decide whether a stale write is retried or
surfaced; before/after hooks run an effect transactionally but do not know it is
an outbox enqueue; `WithVetForWrite` invokes validation but contains no rules.

That boundary is deliberate and load-bearing. It is what lets the same `db` layer
serve key orchestration, and it is why the reconcilers, sagas, state machines,
and fencing protocols live *above* it, in application code, composed from
primitives rather than inherited from a framework.

The recurring mistake the whole set guards against: assuming one mitigation
covers a neighbouring failure it does not touch. An optimistic `version` does not
make delivery reliable; an outbox does not deduplicate operations; an oplog
ticket does not provide tamper-evidence. Robustness comes from composing narrow,
correct primitives — never from one that pretends to do everything.

---

## Caching (in-memory or Redis)

Caching belongs in the **repository**, as a decorator (`CachingKeyRepository`)
implementing the same interface — never in the orchestrator. The reasoning
follows from the responsibilities above: retrieving an aggregate is the
repository's job, so the cache is a transparent optimization behind the interface
the orchestrator already depends on, and — critically — **invalidation
co-locates with mutation**. The repository is the one place every write passes
through, so it is the only place that can reliably evict on write. A cache in the
orchestrator would scatter invalidation across every use case, and the one that
forgets serves stale data.

Three carve-outs, because naive caching here undermines the rest of the design:

- **The read-modify-write path must stay authoritative.** `WithVersion` is only
  correct if the version it compares against is current. A `Save` that computes
  its guard from a stale cached version produces spurious conflicts or a lost
  update — defeating the concurrency control. Rule: serve the read-only path from
  cache, but reads that feed a versioned write bypass the cache (go to the
  primary). The repository knows which is which; a dumb wrapper does not, which is
  why the cache lives *inside* the repository.
- **A distributed cache reintroduces the dual-write problem.** Writing Postgres
  and writing/invalidating Redis are two non-transactional writes. Don't try to
  make them atomic — treat cache state as *derived* from the source of truth:
  prefer **invalidate-on-write** (delete is idempotent and retry-safe) over
  update-on-write, and drive cross-instance invalidation off the **oplog/outbox**
  — the same CDC stream that publishes changes evicts cache entries. The cache
  stays a derivative of the DB, not a second source of truth.
- **In-memory vs. Redis are different problems.** A per-process in-memory cache
  can't be invalidated by other instances, so it is safe only for
  effectively-immutable data (an *active* key's material never changes) or under a
  short, tolerable TTL. Redis is shared (cross-instance invalidation works) but is
  a network dependency: guard it with the circuit breaker and **fail open to the
  DB** — a cache miss or Redis outage degrades to a database read, never an error.

This keeps caching consistent with axiom 1: the cache is derived and
reconcilable, and the database remains the single source of truth.

---

## Status and scope

These are **design artifacts**: interface sketches and specifications, not a
compilable module. They are **Postgres-first** — several primitives (advisory-lock
migrations, `SERIALIZABLE` serialization-failure retries, `RETURNING`-based
optimistic locking) rely on Postgres semantics, a deliberate trade Boundary also
makes. The stubbed bodies in the Go sketches (`reserveIntent`, `retryOrFail`, the
collaborator interfaces) mark the seams where this design meets a concrete
codebase.

---

## Idempotency design notes: using `WithOnConflict`

**Idempotency lives at the boundary where a duplicate request enters, not on every domain object and not (usually) in one global table.** Let me separate the two mechanisms first, because `WithOnConflict` and a dedicated idempotency store solve different halves and you likely want both.

### What `WithOnConflict` gives you, and its limit

`WithOnConflict` makes a specific _insert_ idempotent when the row carries a natural unique key. If a `Key` has a unique constraint on `(correlation_id)` — as in the citius-server flow — then a retried create hits `ON CONFLICT (correlation_id) DO NOTHING` and the second attempt no-ops instead of inserting a duplicate. That's real idempotency, for free, with no extra table.

But it only covers the **create** case, and only when a natural unique key exists. It does nothing for:

- **Non-create operations** — a retried "rotate key" or "transition to disabled" isn't an insert; there's no conflict to catch.
- **Returning the original result.** `DO NOTHING` tells you a row already existed; it doesn't hand back _what the first call produced_ (the generated ARN, the response body). For an ambiguous-commit retry, the client needs the original outcome, not just "already done."
- **Operations spanning multiple rows/aggregates**, where no single unique constraint expresses "this request already ran."

So `WithOnConflict` is the right tool for the **narrow, common case**: an idempotent create keyed on a natural business identity. Reach for it first whenever the operation _is_ an insert with a natural key.

### When you need the dedicated idempotency store

The dedicated interface exists to cover what `WithOnConflict` can't: a general **request-level** dedup that works for any operation and can replay the original result. This is your `IdempotencyStore` from `robust.go` — a single `idempotency_keys` table:

```
key (unique)  ·  request_hash  ·  status  ·  response  ·  expires_at
```

The client supplies a request id; you `Reserve` it (an insert, itself using `WithOnConflict` under the hood — note the two mechanisms compose), do the work in the same transaction, and `Complete` it with the response. A retry finds the completed record and returns the stored response — solving the ambiguous-commit replay that `WithOnConflict` alone can't.

Crucially this is **one table, reused by every operation** — not a per-domain-object thing. The idempotency key is metadata about _a request_, so it lives with requests, not smeared across every entity's schema.

### So: which of your two options?

Your framing offered "dedicated interface" vs. "keys on every object." The answer is:

- **Dedicated `IdempotencyStore`, yes** — as a single, cross-cutting, request-level table. This is the general mechanism.
- **Keys on every domain object, no.** Don't add an `idempotency_key` column to `Key`, `Policy`, `Template`, etc. That conflates request identity with entity identity, bloats every schema, and still doesn't give you result-replay. What domain objects _may_ legitimately carry is a **natural unique business key** (like `correlation_id`) that `WithOnConflict` targets — but that's the entity's own identity, not an idempotency token bolted on.

The clean rule of thumb:

|Situation|Mechanism|
|---|---|
|Create with a natural unique key|`WithOnConflict` on that key — no extra table|
|Any operation, need result-replay, ambiguous-commit safety|dedicated `IdempotencyStore` (one shared table)|
|Non-create mutation (rotate, transition, delete)|dedicated `IdempotencyStore`|
|Multi-aggregate operation|dedicated `IdempotencyStore` at the use-case boundary|

They aren't alternatives — the store _uses_ `WithOnConflict` for its own reservation insert, and simple creates can skip the store entirely and rely on the natural-key conflict.

### Two things to get right

**Where the reservation lives — same transaction as the work.** The whole point is that reserve + work + complete commit atomically. If reservation is a separate transaction, a crash between reserve and work leaves a dangling `in_flight` key with no effect — recoverable, but only via the reconciler. Keeping them in one `DoTx` means a crash rolls back cleanly and the retry starts fresh. (This is exactly the software-provider "regenerate on crash" property from earlier.)

**Scope the key to the operation, and hash the request body.** The stored `request_hash` lets you reject the dangerous case — the _same_ key arriving with a _different_ payload (a client bug, or an attack) — with a `409`-style error rather than silently returning the wrong cached result. And the key should be scoped per operation type (or include it), so key `abc` for "create" and `abc` for "rotate" don't collide.

Architecturally, this sits where you'd expect from the layering we built: `WithOnConflict` is a `db`-layer option (mechanism); the `IdempotencyStore` is a cross-cutting concern the **orchestrator** invokes at the use-case boundary (it wraps the whole operation), backed by its own tiny repository. The domain repositories stay clean — they enforce entity invariants and natural-key conflicts; they don't each carry request-dedup machinery.

Net: use `WithOnConflict` for idempotent creates keyed on a real business identity, add one shared `IdempotencyStore` for general request-level idempotency with result-replay, and keep idempotency keys off your domain objects entirely — the store composes on top of `WithOnConflict` rather than competing with it.