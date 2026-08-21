# Gap Analysis — `internal/db` v1 vs. `gorm-layer-spec.md`

Two-way comparison between the **implemented package** (`internal/db`, inventoried in
[`inventory_db_layer_v1.md`](./inventory_db_layer_v1.md)) and the **specification**
([`gorm-layer-spec.md`](./gorm-layer-spec.md)), followed by a unified functional set that
merges both.

Legend used throughout:

| Mark | Meaning |
|---|---|
| ✅ | Present in both, semantics compatible |
| ⚠️ | Present in both, but with a materially different design or a narrower scope |
| ❌ | Specified, absent from the package |
| ➕ | Present in the package, absent from (or excluded by) the specification |

A note on baselines: the package is a signature-complete skeleton (47 stubbed bodies), so
"present" below means *declared in the contract*, not *executing*. Where a gap is a
consequence of a design decision recorded in `IMPLEMENTATION_PLAN.md`, that decision is named.

---

## 1. Coverage map by specification section

### A. Data ↔ SQL abstraction

| Spec item | Status | Package equivalent |
|---|:--:|---|
| `Reader` / `Writer` interfaces | ✅ | `Reader`, `Writer`, `ReadWriter` in `interfaces.go` |
| `LookupById` | ✅ | `LookupByID` |
| `LookupWhere` (single row by predicate) | ❌ | — (`SearchWhere` + take first, or `LookupByID` + `WithWhereClause`) |
| `SearchWhere` | ✅ | `SearchWhere` |
| `Create` / `Update` / `Delete` | ✅ | same |
| `Query` / `Exec` / `ScanRows` (raw surface) | ⚠️ | Only `Escape(fn func(*gorm.DB, ...Option) error)` — an unstructured hatch, not a parameterized raw-SQL API |
| Resource contract (`TableName`, `GetPublicId`, `GetVersion`) | ⚠️ | Only GORM's `Tabler` (`TableName`) and `core.VetForWriter` are required. No `GetPublicId`/`GetVersion` contract — a deliberate refusal to couple domain models to the layer (D8) |
| Public-ID abstraction (prefixed IDs, seedable PRNG) | ⚠️ | Lives in `internal/core` (`core.NewID`), not in `db`. Correct placement, but the layer's oplog path depends on it |
| `WithFieldMaskPaths` | ✅ | `WithColumns` |
| `WithNullPaths` | ❌ | **No way to explicitly set a column to NULL.** GORM's zero-value ambiguity is only half-solved |
| `WithWhere` | ✅ | `WithWhereClause` |
| `WithLimit` | ❌ | — |
| `WithOrder` | ❌ | — |

**Assessment.** The core seam is in place and is arguably better specified than the spec
(per-method option applicability is documented on the interface). The result-shaping surface is
the real hole: without `WithLimit`/`WithOrder`, any batched consumer (outbox relay, reconciler
sweep, paginated list API) must drop to `Escape`, defeating the mockable seam. `WithNullPaths`
is a correctness gap, not an ergonomics one.

### B. Transaction mechanics

| Spec item | Status | Package equivalent |
|---|:--:|---|
| `DoTx(ctx, policy, handler)` retryable wrapper | ⚠️ | `DoTx(ctx, handler, opt...)` — loop present, but the **retryable-error classifier is not caller-supplied**: `isRetryable` is a package-private function with no option to override it. The spec is explicit that the classifier is the app's |
| `WithBackoff` / `RetryPolicy` (bounded + exponential + jitter) | ✅ | `Backoff` interface, `ConstBackoff`, `ExpBackoff` (full jitter), `WithRetryLimit`, `WithBackoff` |
| `WithTxIsolation(level)` | ❌ | — No way to request `SERIALIZABLE` for a multi-row invariant, or `READ ONLY DEFERRABLE` for reports |
| Nested-tx / savepoint awareness (`IsTx`, tx reuse) | ❌ | `runInTx` always calls `Begin`. A repository method that opens its own `DoTx` inside a caller's `DoTx` will nest blindly |
| Transaction-consistent time — `Now(ctx)` | ❌ | Timestamps come from GORM `autoCreateTime`/`autoUpdateTime` ⇒ per-statement drift within a transaction |
| `WithReadOnly` transaction | ❌ | — |

**Assessment.** `DoTx` and backoff are solid. The three missing items are each load-bearing for a
distributed workload: without `WithTxIsolation` the only concurrency control available is
optimistic locking at `READ COMMITTED`; without savepoint awareness, repositories cannot compose
into an orchestrator's transaction (which is exactly the layering `design-docs/README.md`
prescribes); without `Now(ctx)` an oplog entry and the row it describes can carry different
timestamps.

### C. Concurrency-control primitives

| Spec item | Status | Package equivalent |
|---|:--:|---|
| `WithVersion(*uint32)` — optimistic locking | ⚠️ | Expressed by the caller as `WithWhereClause("version = ?", v)` + `WithColumns(...)`, per decision **D8**. The mechanism works; the guarantees do not — see below |
| `WithOnConflict` — upsert / idempotent insert | ❌ | **Absent.** The single most consequential gap |
| `WithLockForUpdate` (`FOR UPDATE`, `SKIP LOCKED`, `NOWAIT`) | ❌ | Marked optional in the spec; absent here too |
| Advisory locks (`WithAdvisoryLock`, `TryLock`) | ❌ | Marked optional in the spec; absent here — but §G's single-runner depends on it |
| `WithReturnRowsAffected` | ❌ | **Absent.** No caller can read `RowsAffected` |

**Assessment — the most important finding in this document.** Three defects compound:

1. A stale compare-and-swap and a genuinely missing row **both surface as `CodeNotFound`**
   (`TestUpdate_WithWhereClause_StaleVersion` asserts exactly this). The caller cannot tell "you
   lost a race, re-read and retry" from "this resource is gone, give up" — which is precisely
   the branch a retry classifier has to make.
2. Without `WithReturnRowsAffected`, the zero-rows signal that means "stale CAS" or "conflict
   no-op" is unavailable to the caller by any route.
3. Without `WithOnConflict`, there is **no idempotent-write primitive at all**. Every pattern in
   `distributed-failure-modes.md` that answers *ambiguous commit* (#3) and *duplicate
   processing* (#4) — the idempotency key, the outbox dedup id, the seed-before-runtime
   migration — is built on `INSERT … ON CONFLICT`. `design-docs/README.md` devotes a whole
   section to `WithOnConflict` as the base of the `IdempotencyStore`; the package offers only
   `CodeAlreadyExists` after the fact, which is a different (and racier) thing.

D8's reasoning — do not impose a version convention on domain models — is sound. But "no
convention" need not mean "no typed outcome": a `WithVersion` option and a distinct
`ErrStaleVersion` can be offered *additionally* without forcing any base type on the model.

### D. Write-safety hooks

| Spec item | Status | Package equivalent |
|---|:--:|---|
| `VetForWrite` invocation at the write choke point | ✅ | `core.VetForWriter` invoked in step 3 of every single-row write |
| `WithVetForWrite` (caller-supplied validator) | ❌ | Only the *model-implemented* interface exists. Rules that do not belong on the model (cross-aggregate, request-scoped) have nowhere to attach |
| `WithSkipVetForWrite` | ✅ | same |
| `WithBeforeHook` / `WithAfterHook` running **in the same transaction** | ⚠️ | `WithBeforeWrite`/`WithAfterWrite` exist, but their signature is `func(any) error` — **no `ctx`, no `Reader`, no `Writer`**. A hook therefore cannot perform a transactional write, which is the entire property the spec claims for it ("this is how the application implements a transactional outbox"). As typed, they are observation/validation hooks only |

**Assessment.** The hook *points* are right; the hook *signature* forecloses their headline use
case. `WithAfterWrite` is also documented ambiguously ("the write has already been committed at
this point"), which contradicts running inside the caller's `DoTx`.

### E. Audit / CDC (oplog)

| Spec item | Status | Package equivalent |
|---|:--:|---|
| `WithOplog(...)` — in-tx entry write | ✅ | `WithOplog()`, plus a second style `WithOperation` (accumulate, emit one entry per transaction) that the spec does not contemplate |
| Ticket / aggregate serialization (`GetTicket`, `WithTicket`) | ❌ | **Absent from the package**, although `README.md` specifies the mechanism in detail (get ticket → execute → redeem, retry on failure). `NewOplogEntry` takes `version` as a parameter with no producer, and there is no `ErrTicketAlreadyRedeemed` |
| Ticket rows seeded by migration | ❌ | No seeding facility (see §G) |
| `WithOplogWrapper` — envelope encryption (AEAD) | ⚠️ | The package protects entries with a **MAC** (`mac`, `mac_algorithm`, `mac_key_id`, `computeMAC`/`verifyMAC`, `CodeDataLoss` on mismatch) — integrity and authenticity, **not confidentiality**. A deliberate, defensible substitution, but a plaintext `operations` blob is a different at-rest posture than the spec assumed |
| Domain sharding of the log | ➕ | `WithDomain` + `oplog_entries_<domain>` + unique `(version, domain)` — beyond the spec |

**Assessment.** The package's oplog design is *richer* than the spec in structure (proto-typed
operations, per-transaction batching, domain sharding, per-entry MAC) and *incomplete* in
mechanism: there is no way to allocate the `version` it makes unique-indexed, so the ordering
guarantee the design rests on has no implementation. `README.md`'s own conclusion —
"`GetTicket(ctx, domainName)`" — is unbuilt. See also inventory §7.1: the MAC function itself has
no plumbing from `New`.

### F. Observability & operational safety

| Spec item | Status | Package equivalent |
|---|:--:|---|
| Context propagation | ✅ | `ctx` on every method |
| `WithQueryTimeout` | ❌ | Per-call deadlines only via a caller-derived `ctx`; no `statement_timeout` support |
| Typed error taxonomy | ⚠️ | `wrapError`/`classifyDriverError` map onto `internal/errors` codes — but the vocabulary is **coarser than the spec requires**: no `ErrStaleVersion` (collapses into `CodeNotFound`), no `ErrTicketAlreadyRedeemed`, and `ErrSerializationFailure` / `ErrDeadlock` / connection failure all collapse into `CodeUnavailable`. The spec calls this translation "one of the layer's most important jobs" |
| `WithDebug` / tracing & span hooks | ⚠️ | `gormLogger` → `slog` with slow-query warning (`WithSlowQueryThreshold`); no `WithDebug` toggle, no tracing/span hook |
| Connection-pool configuration | ✅ | `WithMaxOpenConns`, `WithMaxIdleConns`, `WithConnMaxLifetime` |
| Change-safe reconnect wrapper | ✅ | `SwapSafeDB` + `Swap` — a concrete, race-tested realization of the spec's "atomically swaps the underlying handle" |
| Read/write routing: `WithReadOnly` → replica | ❌ | `WithReadReplicas` registers DBResolver at construction, but there is **no per-call routing control** — no way to force a read to the primary |
| Primary pinning / LSN-wait helper | ❌ | Absent ⇒ **read-your-writes is unachievable** through the interfaces. Failure mode #13 in `distributed-failure-modes.md` has no mitigation. This also breaks the caching rule in `design-docs/README.md` ("reads that feed a versioned write bypass the cache and go to the primary") |

### G. Schema evolution

| Spec item | Status | Package equivalent |
|---|:--:|---|
| Versioned, ordered migrations | ✅ | `Migration` + `Migrator.Register` + `Migrate` (ascending ID, gormigrate-tracked, idempotent) |
| Dirty-state tracking / halt on partial apply | ⚠️ | Delegated to gormigrate's behaviour; not an explicit contract, and no exposed "is dirty / current version" accessor |
| Advisory-lock single-runner | ❌ | **Absent.** N replicas starting concurrently will race to migrate |
| Idempotent seeding | ❌ | Absent as a facility; also blocked by the missing `WithOnConflict` |
| Pre-migration check/repair hooks | ❌ | Absent |
| Rollback | ➕ | `RollbackLast`, `RollbackTo` — beyond the spec |

---

## 2. Gaps: specified but absent from the package

Ordered by consequence.

| # | Missing capability | Property lost | Failure mode left unmitigated |
|---|---|---|---|
| G1 | `WithOnConflict` (upsert / `ON CONFLICT DO NOTHING`/`DO UPDATE`) | Idempotent writes | #3 ambiguous commit, #4 duplicate processing, #14 seeding race |
| G2 | Distinct stale-CAS outcome (`ErrStaleVersion` / `WithReturnRowsAffected`) | Ability to distinguish "lost a race" from "gone" | #2 lost update — the retry decision is unmakeable |
| G3 | Full typed error taxonomy (serialization vs deadlock vs unavailable; ticket-redeemed) | Callers branch on meaning; caller-supplied retry classifiers | #11 retry storm, #2 lost update |
| G4 | Caller-supplied retry classifier on `DoTx` | Mechanism-not-policy boundary for retry | #11 retry storm |
| G5 | Oplog ticketing (`GetTicket`/`Redeem`) | Serial, gap-free ordering per domain | Oplog ordering guarantee is unimplementable; #14 |
| G6 | Hook signature carrying `ctx` + tx-scoped `Reader`/`Writer` | In-transaction side effects (outbox, audit) | #1 dual-write |
| G7 | `WithTxIsolation` | Correctness for multi-row invariants (`SERIALIZABLE`) | #2 write skew |
| G8 | Read routing: `WithReadOnly`, primary pinning, LSN wait | Read-your-writes | #13 stale read |
| G9 | Nested-tx / savepoint awareness (`IsTx`) | Repository composability inside an orchestrator's `DoTx` | Layering in `design-docs/README.md` is not realizable |
| G10 | Advisory locks (+ migration single-runner, idempotent seeding, pre-migration hooks) | Cross-process mutual exclusion; exactly-once bootstrap | #9 split-brain, #14 seeding race |
| G11 | `WithLimit`, `WithOrder` | Predictable result shaping; batched sweeps | Outbox relay and reconciler cannot page without `Escape` |
| G12 | `WithNullPaths` | Explicitly nulling a column | Silent-no-op partial updates |
| G13 | `Now(ctx)` transaction time | Coherent `created_at`/`updated_at` across a unit of work | Timestamp drift between a row and its oplog entry |
| G14 | `WithQueryTimeout` | Bounded statement time; bounded lock hold | #6 held locks, #12 gray failure |
| G15 | `LookupWhere`; structured `Query`/`Exec`/`ScanRows` | Single-row-by-predicate; parameterized raw access without `Escape` | Ergonomics; pressure to leak `*gorm.DB` |
| G16 | `WithLockForUpdate` (`SKIP LOCKED`) | Work-queue claiming under contention | Marked optional in the spec |
| G17 | `WithOplogWrapper` (AEAD at rest) | Confidentiality of audit payloads | Package substitutes integrity-only MAC |

---

## 3. Gaps: present in the package, absent from the specification

| # | Capability | Value | Verdict |
|---|---|---|---|
| P1 | `CircuitBreaker` + `WithCircuitBreaker` + `CircuitState`, applied to every operation and `Ping` | Fail-fast under a degraded DB (#12 gray failure) | **Keep.** The spec's exclusion table lists "circuit breakers on external dependencies" as out of scope; the database is *this layer's own* dependency edge, so a breaker here is infrastructure, not application policy. The exclusion should be reworded, not enforced |
| P2 | `SwapSafeDB` / `Swap` as an explicit exported type | Concrete realization of the spec's "change-safe connection wrapper", with the locking discipline and race tests already designed | **Keep.** Promote into the unified spec |
| P3 | `Escape(fn func(*gorm.DB, ...Option) error)` | A single, greppable, auditable leak point instead of an open `Reader.DB()` accessor (D7) | **Keep, constrain.** Document as repository-only and treat each use as a request for a first-class option |
| P4 | Generic helpers (`LookupBy[T]`, `Create[T]`, …) | Compile-time type safety without generic interface methods (D1) | **Keep.** Purely additive |
| P5 | `WithTableName` | Alternate-table targeting: shards, partitions, migration shadows — and the mechanism behind oplog domain tables | **Keep** |
| P6 | Oplog **domain sharding** (`WithDomain`, `oplog_entries_<domain>`, unique `(version, domain)`) | Independently replayable/reconstructable audit shards per package | **Keep.** Strictly richer than the spec's single log |
| P7 | `WithOperation` — accumulate operations, one entry per **transaction** | Preserves the transaction boundary in the log (the `Key` + `KeyVersion` case from `README.md`), which per-write entries destroy | **Keep.** Resolves a real problem the spec did not model |
| P8 | Per-entry **MAC** (`computeMAC`/`verifyMAC`, `mac_algorithm`, `mac_key_id`, `CodeDataLoss`) | Integrity + authenticity of audit entries; verifiable independently of the writer | **Keep**, and treat AEAD (G17) as complementary, not alternative |
| P9 | `DeleteWhere` (bulk delete, hook-free by contract) | Cascade/cleanup paths | **Keep.** Its hook-free-ness must stay explicit |
| P10 | `Migrator.RollbackLast` / `RollbackTo` | Operational recovery from a bad migration | **Keep**, with the caveat that forward-only is the safer production default |
| P11 | `gormLogger` → `slog` bridge with `WithSlowQueryThreshold` | Context-carrying structured persistence logs | **Keep**; extend with the spec's `WithDebug`/tracing hooks |
| P12 | `core.VetForWriter` as a **model-implemented** interface | Validation cannot be forgotten at a call site — stronger than an opt-in option | **Keep**, and add the spec's option form alongside it |
| P13 | Documented per-method option applicability on the interface | Prevents silently-ignored options | **Keep.** Adopt as a contract convention |

---

## 4. Divergences to resolve

| Topic | Specification | Package (v1) | Resolution adopted in §5 |
|---|---|---|---|
| Optimistic locking | First-class `WithVersion(*uint32)`, layer performs CAS + increment, typed conflict | Caller-expressed `WithWhereClause("version = ?", v)`; stale ⇒ `CodeNotFound` (D8: no convention imposed) | **Both.** Keep `WithWhereClause` as the general predicate; add `WithVersion` as an *opt-in* CAS that requires no base type (the column name is a parameter) and yields `ErrStaleVersion` + rows-affected |
| Validation hook | `WithVetForWrite` option | `core.VetForWriter` on the model | **Both.** Interface = unbypassable default; option = rules that do not belong on the model |
| Write hooks | Run inside the write's transaction, rolled back atomically | `func(any) error` — cannot touch the transaction | **Widen the signature** to `func(ctx, Reader, Writer, any) error`; state explicitly that both hooks run inside the write's transaction |
| Oplog protection | `WithOplogWrapper` (envelope encryption, AEAD) | MAC over `(Version, Domain, Operations, MacKeyID, Metadata)` | **MAC is mandatory; wrapper optional** and additive for confidentiality |
| Oplog granularity | One entry per mutation, serialized by ticket | Two styles: per-write (`WithOplog`) and per-transaction (`WithOperation`) | **Keep both**, per-transaction as the recommended default |
| Retry classifier | Caller-supplied `func(error) bool` | Package-private `isRetryable` | **Package default + `WithRetryable` override** |
| Circuit breaker | Explicitly out of scope | Interface + option, applied to every operation | **In scope for the DB edge only**; breakers on *other* external dependencies remain the application's |
| Raw SQL | `Query`/`Exec`/`ScanRows` on the interface | `Escape(*gorm.DB)` outside the interface | **Both.** Structured `Query`/`Exec`/`ScanRows` on `Reader`/`Writer`; `Escape` retained as the last resort |

---

## 5. Unified functional set

The merged target: everything the package already declares, plus everything the specification
requires, with the divergences of §4 resolved. This section supersedes both documents as the
contract for v2.

The scope contract is unchanged and remains binding: **(1)** the layer is the sole choke point
between Go data and SQL; **(2)** it provides mechanism, never policy; **(3)** it contains no
application logic and no failure-recovery machinery.

### 5.1 Interfaces and their roles

#### `Reader` — the read seam

Decouples all reads from GORM and the driver; the mockable boundary repositories depend on.

| Method | Role |
|---|---|
| `LookupByID(ctx, dest any, id string, opt ...Option) error` | Fetch one row by primary key. `ErrRecordNotFound` when absent. |
| `LookupWhere(ctx, dest any, where string, args []any, opt ...Option) error` | Fetch **one** row by predicate. `ErrRecordNotFound` when absent; error when ambiguous. |
| `SearchWhere(ctx, dest any, where string, args []any, opt ...Option) error` | Fetch many rows. Empty result is not an error. |
| `Query(ctx, dest any, sql string, args []any, opt ...Option) error` | Parameterized raw `SELECT` into `dest` — the safe escape valve that keeps `*gorm.DB` out of callers. |
| `ScanRows(ctx, sql string, args []any, fn func(Rows) error, opt ...Option) error` | Streaming scan for result sets too large to materialize. |
| `IsTx() bool` | Reports whether this handle is transaction-scoped, so a repository can join the caller's transaction instead of opening its own. |
| `Now(ctx) (time.Time, error)` | The transaction's timestamp — one coherent time for every row written in a unit of work. |

#### `Writer` — the write seam and the mutation choke point

Owns the write lifecycle and the transaction boundary. Every mutation in the application passes
through it.

| Method | Role |
|---|---|
| `Create(ctx, value any, opt ...Option) error` | INSERT. `ErrConflict` on unique violation (unless `WithOnConflict` absorbs it). |
| `Update(ctx, value any, opt ...Option) error` | UPDATE. `ErrRecordNotFound` when the key is absent; `ErrStaleVersion` when a CAS guard fails. **These are distinct outcomes.** |
| `Delete(ctx, value any, opt ...Option) error` | DELETE by primary key. |
| `DeleteWhere(ctx, model any, where string, args []any, opt ...Option) error` | Bulk DELETE. Hook-free and vet-free **by contract**. |
| `Exec(ctx, sql string, args []any, opt ...Option) error` | Parameterized raw DML. |
| `DoTx(ctx, handler TxHandler, opt ...Option) error` | Retryable transactional unit of work. Joins an active transaction as a savepoint when `IsTx()`. |
| `GetTicket(ctx, domain string) (*Ticket, error)` | Reserve the next oplog version for `domain` (optimistic; see §5.4). |
| `RedeemTicket(ctx, t *Ticket, opt ...Option) error` | Commit the reservation. `ErrTicketAlreadyRedeemed` (retryable) when another transaction won. |
| `AdvisoryLock(ctx, key uint64, opt ...Option) (unlock func() error, err error)` | Cross-process mutual exclusion (session- or tx-scoped). `TryLock` variant returns immediately. |

Execution order for every single-row write (unchanged from v1, extended):

```
1. CircuitBreaker.Execute        → ErrUnavailable if open
2. WithBeforeWrite hook          (ctx, tx-scoped Reader/Writer, value) — abort on error
3. VetForWrite                   core.VetForWriter on the model, then WithVetForWrite fn,
                                 unless WithSkipVetForWrite
4. SQL statement                 field mask / null paths / where / version CAS / on-conflict
                                 / locking clause applied here
5. rows affected                 published via WithReturnRowsAffected; 0 rows under a CAS
                                 guard ⇒ ErrStaleVersion
6. WithAfterWrite hook           (ctx, tx-scoped Reader/Writer, value) — same transaction,
                                 rolled back atomically on error
7. oplog                         WithOplog writes the entry, or WithOperation appends to the
                                 caller's operation list
```

#### `ReadWriter`

`Reader` + `Writer`. The dependency of any repository that both reads and writes. Satisfied by
`*DB`, `*SwapSafeDB`, and every transaction-scoped handle — which is what makes a repository
method work standalone *or* inside an orchestrator's `DoTx` unchanged.

#### `TxHandler`

```go
type TxHandler func(ctx context.Context, r Reader, w Writer) error
```

The unit of work. `r`/`w` are transaction-scoped and must not escape. Non-nil ⇒ rollback,
nil ⇒ commit.

#### `Backoff`

`Next(attempt int) time.Duration`. Implementations: `ConstBackoff` (fixed), `ExpBackoff`
(truncated exponential, full jitter — the anti-thundering-herd default for production).

#### `CircuitBreaker`

`Execute(ctx, fn) error` + `State() CircuitState` (`CircuitClosed`/`CircuitHalfOpen`/`CircuitOpen`).
Guards the layer's own database edge; returns `ErrUnavailable` without calling `fn` when open.

#### `Migrator` (schema companion)

| Method | Role |
|---|---|
| `Register(migrations ...Migration) *Migrator` | Accumulate versioned migrations (`ID`, `Migrate`, `Rollback`). |
| `Migrate(ctx, opt ...Option) error` | Apply pending migrations in ascending ID order, **under an advisory lock** so N replicas run them exactly once. Idempotent. Halts and marks dirty on failure. |
| `Version(ctx) (string, bool /*dirty*/, error)` | Current schema version and dirty flag. |
| `RollbackLast(ctx) error` / `RollbackTo(ctx, id) error` | Operational reversal (forward-only remains the production default). |
| `WithPreMigrationHook(fn)` | Validate or repair assumptions before a migration runs. |

Seeding (oplog ticket rows, reference data) is an ordinary migration using
`INSERT … ON CONFLICT DO NOTHING`, run under the same lock — the precondition that makes runtime
ticket locking work.

#### `OplogEntry` (audit / CDC record)

| Element | Role |
|---|---|
| `NewOplogEntry(ctx, version, operations, metadata, opt...)` | Build a sealed entry from a ticket-allocated `version`, an ordered `[]*Operation`, and metadata. |
| `computeMAC` / `verifyMAC` | Integrity + authenticity over `(Version, Domain, Operations, MacKeyID, Metadata)`; `ErrDataLoss` on mismatch. |
| `writeToDB(ctx, w Writer, opt...)` | Insert through a `Writer` ⇒ commits in the caller's transaction. Table is `oplog_entries_<domain>`. |

Out of scope, unchanged: draining, publishing, and consuming the log.

#### Concrete types

| Type | Role |
|---|---|
| `DB` | Plain `ReadWriter` over `*gorm.DB`. Tests and single-node services. |
| `SwapSafeDB` | `DB` + `RWMutex`; `Swap(ctx, *gorm.DB)` atomically replaces the handle after draining in-flight calls. Credential rotation, replica promotion, failover. |
| `Escape(fn func(*gorm.DB, ...Option) error)` | Last-resort raw-GORM hatch on both. Repository-layer only; every use is a candidate for a first-class option. |
| Generic helpers `LookupBy[T]`, `LookupWhere[T]`, `SearchWhere[T]`, `Create[T]`, `Update[T]`, `Delete[T]`, `DeleteWhere[T]` | Type-safe call sites over the `any`-typed interfaces. |

#### Typed error vocabulary

Translating driver/SQLSTATE errors into stable meanings is one of the layer's primary jobs.
Callers must never inspect driver strings.

| Error | Raised when | Typical caller response |
|---|---|---|
| `ErrRecordNotFound` | Zero rows for a key or predicate | 404 / give up |
| `ErrStaleVersion` | CAS guard matched zero rows | Re-read and retry |
| `ErrConflict` | Unique-constraint violation (23505) | Idempotent replay or reject |
| `ErrSerializationFailure` | SQLSTATE 40001 | Retry (default classifier: yes) |
| `ErrDeadlock` | SQLSTATE 40P01 | Retry (default classifier: yes) |
| `ErrTicketAlreadyRedeemed` | Concurrent oplog version allocation | Retry whole transaction |
| `ErrForeignKeyViolated` | FK violation | Fix precondition |
| `ErrInvalidArgument` | Bad model / bad options / vet failure | Reject |
| `ErrUnavailable` | Connection loss, breaker open, retries exhausted, timeout | Back off / shed |
| `ErrDataLoss` | MAC mismatch, corruption indicators | Alert, do not retry |

Each maps onto an `internal/errors` code and is matchable with `errors.Is` so a caller-supplied
`WithRetryable` classifier can be written against meanings rather than codes.

### 5.2 Unified option catalogue

Every option states what it enables and where it applies. `New`/`NewSwapSafe` options are
resolved once and frozen; all others are per operation.

#### Construction (`New`, `NewSwapSafe`)

| Option | Enables | Use where |
|---|---|---|
| `WithReadReplicas(...gorm.Dialector)` | SELECT round-robin across replicas (DBResolver); transactions stay on the primary | Read offloading in multi-replica deployments |
| `WithMaxOpenConns(n)` / `WithMaxIdleConns(n)` / `WithConnMaxLifetime(d)` | Bounded resource use; periodic recycling so the pool picks up a failover or DNS change | Always set explicitly in production |
| `WithCircuitBreaker(cb)` | Fail-fast on a degraded database instead of pile-on | Production services; omit in tests |
| `WithSlowQueryThreshold(d)` | Warn-level `"slow query"` logging above `d` (default 200ms) | Contention and gray-failure diagnosis |
| `WithDebug()` | Verbose statement logging | Local development, targeted incident debugging — never a default |
| `WithTracer(t)` | Spans around statements | Distributed tracing deployments |
| `WithOplogKeyID(keyID)` | Names the MAC key for oplog entries (DB-level default) | Set once at startup from deployment config |
| `WithMACProvider(p)` | Supplies the compute/verify MAC functions to the write path | **Required** for `WithOplog` to work — closes inventory gap §7.1 |
| `WithQueryTimeout(d)` | Default per-statement deadline (`statement_timeout`) | Bounds held locks and gray-failure blast radius |

#### Result shaping (reads, and `Update`/`Delete` predicates)

| Option | Enables | Use where |
|---|---|---|
| `WithWhereClause(where, args...)` | An additional parameterized predicate | Reads; and `Update` for arbitrary guards |
| `WithLimit(n)` | Bounded result sets | Outbox relay batches, reconciler sweeps, paginated list APIs |
| `WithOrder(order)` | Deterministic ordering | Anything paged; FIFO queue draining (`created_at asc`) |
| `WithTableName(name)` | Targets an alternate table for one call | Shards, partitions, migration shadow tables, oplog domain tables |

#### Write shaping

| Option | Enables | Use where |
|---|---|---|
| `WithColumns(cols...)` (field mask) | Writes exactly the named columns — defeats GORM's zero-value ambiguity and full-row clobbering | Every partial update; maps onto protobuf `FieldMask` |
| `WithNullPaths(cols...)` | Explicitly sets columns to NULL | Clearing optional fields; **must be disjoint from `WithColumns`** |
| `WithVersion(&v, opt column name)` | Compare-and-swap on a version column, with increment on success; zero rows ⇒ `ErrStaleVersion` | Every read-modify-write on a contended aggregate. Repositories should make it mandatory for their aggregate rather than leaving it to callers |
| `WithOnConflict(target, action)` | `ON CONFLICT … DO NOTHING` / `DO UPDATE` ⇒ **idempotent insert** | Idempotency-key reservation, outbox dedup, natural-key creates, migration seeding |
| `WithLockForUpdate(mode)` | `FOR UPDATE`, `SKIP LOCKED`, `NOWAIT` | High-contention rows where optimistic retries thrash; `SKIP LOCKED` for work-queue claiming |
| `WithReturnRowsAffected(*int64)` | Exposes the rows-affected count | Required to *use* `WithVersion` and `WithOnConflict` correctly — it is how "stale CAS" and "conflict no-op" are detected |

#### Write-safety hooks

| Option | Enables | Use where |
|---|---|---|
| `WithBeforeWrite(fn func(ctx, Reader, Writer, any) error)` | Pre-write effect or check **inside the write's transaction**; non-nil aborts | Normalization, cross-row preconditions |
| `WithAfterWrite(fn func(ctx, Reader, Writer, any) error)` | Post-write effect **in the same transaction**, rolled back atomically on error | Transactional outbox enqueue, audit rows, derived-state updates. *The layer guarantees atomicity; it does not know what the hook does* |
| `WithVetForWrite(fn func(ctx, core.WriteOp, any) error)` | Caller-supplied validation at the choke point | Rules that do not belong on the model (request-scoped, cross-aggregate) |
| `WithSkipVetForWrite()` | Controlled, auditable bypass | Trusted system/migration writes only — never a default |

The model-implemented `core.VetForWriter` remains the unbypassable baseline; the option is
additive.

#### Transaction control (`DoTx`)

| Option | Enables | Use where |
|---|---|---|
| `WithRetryLimit(n)` | Bounds attempts; exhaustion ⇒ `ErrUnavailable` | Tune per call site by contention |
| `WithBackoff(b)` | Delay curve; `ExpBackoff` adds full jitter | `ExpBackoff` for anything concurrent — jitter is what breaks retry storms |
| `WithRetryable(func(error) bool)` | **Caller-supplied** retry classifier, overriding the default | When a domain error (a redeemed ticket, a stale version) should be retried by the loop |
| `WithTxIsolation(level)` | `READ COMMITTED` (default), `SERIALIZABLE` for multi-row invariants, `READ ONLY DEFERRABLE` for reports. Applied before the first statement | Chosen per operation by the application — the layer only applies it |
| `WithReadOnly()` | Marks the transaction read-only: rejects accidental writes and enables replica routing | Reports, list endpoints |
| `WithSavepoint()` | Join an active transaction via savepoint instead of nesting | Repository methods callable both standalone and inside an orchestrator's `DoTx` |

#### Routing and consistency

| Option | Enables | Use where |
|---|---|---|
| `WithPrimary()` | Forces a read to the primary | Any read feeding a versioned write; cache-bypassing reads |
| `WithLSNWait(lsn, timeout)` | Waits for a replica to replay past a captured LSN, else falls back to the primary | Read-your-writes after a commit |

#### Oplog / audit

| Option | Enables | Use where |
|---|---|---|
| `WithOplog()` | Writes a signed `OplogEntry` for this mutation in the same transaction | Single-mutation transactions |
| `WithOperation(*oplog.Operation)` | Fills a caller-owned operation instead of writing an entry, so several mutations can be emitted as **one entry per transaction** | Multi-aggregate transactions (`Key` + `KeyVersion`) — the recommended default. Mutually exclusive with `WithOplog` |
| `WithDomain(domain)` | Selects the log shard and the `version` ordering scope; table `oplog_entries_<domain>` (default `global`) | One domain per package/aggregate group; enables independent replay and replication per shard |
| `WithOplogKeyID(keyID)` | Per-operation override of the MAC key | Key-rotation windows |
| `WithTicket(*Ticket)` | Attaches a reserved version to the entry; redemption fails with `ErrTicketAlreadyRedeemed` when another transaction won | Every oplog write — this is what makes per-domain ordering gap-free |
| `WithOplogWrapper(w)` *(optional)* | Envelope encryption (AEAD) of entry payloads at rest, on top of the mandatory MAC | Deployments where operation payloads are confidential |

#### Schema

| Option | Enables | Use where |
|---|---|---|
| `WithMigrationLock(key)` | Advisory-lock single-runner for migrations and seeding | Always, when more than one replica can start concurrently |
| `WithPreMigrationHook(fn)` | Validate or repair before applying | Risky migrations |

### 5.3 What stays out of scope

Unchanged from the specification, and reaffirmed:

| Application concern | Primitive the layer provides instead |
|---|---|
| Reconcilers / recovery loops | `SearchWhere` + `WithLimit`/`WithOrder` + `WithVersion` transitions |
| Durable state machines | version column + field-mask updates + `ErrStaleVersion` |
| Outbox **relay**, publishers, consumers | in-tx oplog/outbox **write** + after-hooks |
| Saga orchestration & compensation | atomic transactions + typed errors |
| Retry **policy** (counts, which errors, breaker thresholds) | `DoTx` loop + jittered backoff + `WithRetryable` + typed errors |
| Business **validation rules** | `VetForWrite` hook + `WithVetForWrite` |
| Idempotency-**key** design & storage | `WithOnConflict` + `ErrConflict` |
| Leader election / fencing tokens | advisory locks + `WithVersion` |
| Isolation-level **choice** per operation | `WithTxIsolation` to set it |
| Breakers on non-DB dependencies | (none — the built-in breaker guards the DB edge only) |
| Tamper-evidence chains / Merkle / anchoring | per-entry MAC (+ optional AEAD) only |

### 5.4 Ordering of work

Derived from §2's consequence ranking; each item is independently shippable.

| Phase | Items | Rationale |
|---|---|---|
| 0 — unblock | Fill the 47 stubs; wire `WithMACProvider`; fix stale doc references (inventory §7.2) | Nothing below is testable until the declared contract executes |
| 1 — correctness | G1 `WithOnConflict`, G2 `WithVersion` + `WithReturnRowsAffected` + `ErrStaleVersion`, G3 full error taxonomy, G4 `WithRetryable` | These are the primitives the whole robustness design is built on; without them the composed patterns are unimplementable |
| 2 — transaction integrity | G5 ticketing + seeding, G6 hook signature widening, G7 `WithTxIsolation`, G9 savepoints, G13 `Now(ctx)` | Makes the oplog ordering guarantee real and the repository/orchestrator layering realizable |
| 3 — operational | G8 read routing + LSN wait, G10 advisory locks + migration single-runner + pre-migration hooks, G14 `WithQueryTimeout` | Multi-replica and multi-node safety |
| 4 — ergonomics | G11 `WithLimit`/`WithOrder`, G12 `WithNullPaths`, G15 `LookupWhere`/`Query`/`Exec`/`ScanRows`, G16 `WithLockForUpdate`, G17 `WithOplogWrapper` | Removes the remaining pressure to reach for `Escape` |
