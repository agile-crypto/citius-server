# `internal/dbv2` — Persistent Storage Layer Specification (v2)

> **Superseded** by [`persistent-storage-spec-v3.md`](./persistent-storage-spec-v3.md). Kept for the history of the design; §8 of v3 lists what was removed and why.

The implementation contract for the citius-server persistent storage abstraction: a
super-GORM read/write layer over PostgreSQL, driver-agnostic by construction.

This document supersedes `IMPLEMENTATION_PLAN.md` and the §5 synthesis of
[`gaps_analysis.md`](./gaps_analysis.md), from which it is derived. It is a *specification*:
it defines interfaces, semantics, options and storage shapes, not code. Existing code and tests
in `internal/db` are expected to change substantially; no source or test compatibility is
preserved. Every deviation from v1 traces to a requirement in
[`distributed-failure-modes.md`](./distributed-failure-modes.md),
[`gorm-layer-spec.md`](./gorm-layer-spec.md), or the audit requirements of §7.

---

## 1. Scope contract

Three rules govern what belongs in this layer. They are binding and are the tie-breaker for
every open design question.

1. **It abstracts the link between Go data and SQL storage.** It is the single choke point
   through which all persistence flows; nothing outside it touches GORM or the driver.
2. **It provides mechanism, not policy.** Every option is a primitive the application composes.
   The layer never decides *when* to retry, *which* invariant to enforce, or *how* to reconcile.
3. **It contains no application logic and no failure-recovery machinery.** No reconcilers, state
   machines, outbox relays, saga orchestration, or business rules — only the primitives that make
   those implementable correctly above it.

**Import policy.** `internal/dbv2` may import `internal/core`, `internal/errors`, the generated
`gen/go/server/store` protos, the stdlib, `gorm.io/*`, `gormigrate`, `mattn/go-sqlite3`, and the
KMS-wrapping library. It must **not** import any domain package (`key`, `policy`, `provider`, `service`,
`app`, `template`, `storage`). Drivers (`gorm.io/driver/postgres`, `…/sqlite`) are selected at
the binary layer and reach the layer only as a `gorm.Dialector`.

`mattn/go-sqlite3` is the one exception, and it is admitted for error classification alone. The
layer is written against **this driver specifically**: another SQLite driver reports its codes
differently (`modernc.org/sqlite` returns a `*sqlite.Error` with a `Code() int` method), so
swapping drivers means revisiting `classifySQLiteCode`. Test 5.8 provokes a real `BUSY` and fails
if the driver stops handing the layer this type, so the swap cannot pass unnoticed.
PostgreSQL result codes are read through an anonymous `interface{ SQLState() string }`, so no
PostgreSQL driver is named; SQLite offers no such seam — `sqlite3.Error` exposes its codes as
struct fields with no accessors — so reading them means naming the type. The alternative is
matching the driver's message text, which classifies any error whose text happens to contain
"database is locked", from any dialect. The dependency is already in the graph — `gorm.io/driver/sqlite` links it, so CGO is required for
as long as that driver is the SQLite one — and what the exception buys is a structural check in
place of a string match. It must not spread beyond `errors.go`: nothing
else in the layer may name a driver type.

**Target and portability.** PostgreSQL is the deployment target. Postgres-specific semantics are
used deliberately (advisory locks, `ON CONFLICT`, SQLSTATE 40001 retries, `SKIP LOCKED`,
`READ ONLY DEFERRABLE`, LSN waits). The GORM abstraction is retained so that alternative
dialects — SQLite for tests, others for mock-ups — remain usable; capabilities a dialect cannot
provide must fail with `ErrNotImplemented` at call time, never degrade silently.

---

## 2. Package layout

```
internal/
│   ├── db/
│   ├── doc.go               package documentation and import policy
│   ├── interfaces.go        Reader, Writer, ReadWriter, Ticketer, Oplog; TxHandler
│   ├── db.go                DB struct, Open(), lifecycle, Reader/Writer implementation
│   ├── swap_safe_db.go      SwapSafeDB, Swap(), read-locked delegations
│   ├── options.go           Option, options, all WithXxx constructors
│   ├── errors.go            typed error vocabulary, driver translation, retry classification
│   ├── tx.go                Backoff, ConstBackoff, ExpBackoff, tx/nesting plumbing
│   ├── lock.go              advisory locks
│   ├── routing.go           replica routing, primary pinning, LSN wait
│   ├── ticket.go            Ticket, Ticketer interface and implementation (§7.3)
│   ├── oplog_store.go       Oplog interface: Append / Read / VerifyChain / Head (§7)
│   ├── migrate.go           Migration, Migrator, advisory-lock single-runner, seeding
│   ├── circuit_breaker.go   CircuitBreaker, CircuitState
│   ├── generics.go          typed wrappers over the any-typed interfaces
│   └── logger.go            slog bridge for GORM
├── oplog/               audit structure and crypto — imported by db --> no db import
│   ├── operation.go     Operation / Operations queue marshalling
│   ├── entry.go         Entry value type, TableName(), accessors
│   ├── hash.go          Genesis(), EntryHash(), MetadataHash() over an injected Hasher
│   ├── encrypt.go       AEAD encrypt / decrypt of the operation payload
│   └── verify.go        VerifyChain(entries, head) — chain checking
```

**Note about oplog/db dependencies**: The audit subsystem is split across two packages along the line between *what an entry is* and *how an entry is stored*. If oplog storage is part of the `oplog` package, then there is an import cycle (`oplog` imports `dbv2` for storage of oplogs, `dbv2` imports `oplog` for transactions audit). As a result, the `dbv2` package contains anything that relates to oplog storage, while `oplog` contains the business logic for audit (creation, chain computation, etc.). The `dbv2` package imports the `oplog` package. Also, **create/update/delete operation on oplogs should not generate oplogs**. 

---

## 3. Interfaces and their roles

### 3.1 `Reader` — the read seam

**Role.** Decouples all reads from GORM and the driver. The mockable boundary repositories depend
on; `*gorm.DB` never appears in its signatures.

| Method | Role |
|---|---|
| `LookupByID(ctx, dest any, id string, opt ...Option) error` | Fetch one row by primary key. `ErrRecordNotFound` when absent. |
| `LookupWhere(ctx, dest any, where string, args []any, opt ...Option) error` | Fetch **one** row by predicate. `ErrRecordNotFound` when absent; `ErrMultipleRecords` when the predicate is ambiguous. |
| `FindWhere(ctx, dest any, where string, args []any, opt ...Option) error` | Fetch many rows into a slice. An empty result is **not** an error. |
| `Query(ctx, dest any, sql string, args []any, opt ...Option) error` | Parameterized raw `SELECT` scanned into `dest`. The safe escape valve that keeps `*gorm.DB` out of callers. |
| `ScanRows(ctx, sql string, args []any, fn func(Rows) error, opt ...Option) error` | Streaming scan for result sets too large to materialize. `Rows` is a layer-owned interface (`Next`, `Scan`, `Err`), not `*sql.Rows`. |

`Reader` carries only reads. `IsTx()` and `Now(ctx)` live on `Writer` (§3.2): both exist to
serve write decisions, and a read is correct on either handle without consulting them.

### 3.2 `Writer` — the write seam and the mutation choke point

**Role.** Owns the write lifecycle (hooks → validation → SQL → hooks → audit) and the transaction
boundary. Every mutation in the application passes through it, which is what makes the write-time
invariants structurally true rather than conventional.

| Method | Role |
|---|---|
| `Create(ctx, value any, opt ...Option) error` | INSERT. `ErrConflict` on unique violation, unless `WithOnConflict` absorbs it. |
| `Update(ctx, value any, opt ...Option) error` | UPDATE. `ErrStaleVersion` when `WithVersion` is supplied and the compare-and-swap matched zero rows (including when the row does not exist); `ErrRecordNotFound` when it matched zero rows without `WithVersion`. **The code depends on whether a version guard was requested, not on why the row was unaffected**, and callers branch on it differently. |
| `Delete(ctx, value any, opt ...Option) error` | DELETE by primary key. `ErrStaleVersion` when `WithVersion` is supplied and the compare-and-swap matched zero rows; `ErrRecordNotFound` when it matched zero rows without `WithVersion`. |
| `DeleteWhere(ctx, model any, where string, args []any, opt ...Option) error` | Bulk DELETE. `model` supplies table resolution only; hook and validation options are not among the ones it documents as supported, so passing them is a no-op (§8). Zero rows deleted is not an error. |
| `Exec(ctx, sql string, args []any, opt ...Option) error` | Parameterized raw DML. |
| `IsTx() bool` | Reports whether this handle is transaction-scoped. Lets a repository method join a caller's transaction rather than opening its own. |
| `Now(ctx) (time.Time, error)` | The transaction's timestamp — one coherent time for every row written in a unit of work. Outside a transaction, the current statement time. |
| `DoTx(ctx, handler TxHandler, opt ...Option) error` | Retryable transactional unit of work (§6). |
| `AdvisoryLock(ctx, key uint64, opt ...Option) (unlock func() error, err error)` | Cross-process mutual exclusion via Postgres advisory locks. Blocks until acquired or `ctx` expires. |
| `TryAdvisoryLock(ctx, key uint64, opt ...Option) (unlock func() error, acquired bool, err error)` | Non-blocking variant. The building block for single-runner work and leader-guarded sections; leader election and fencing protocols are built **above** the layer. |

Advisory locks stay on `Writer` because their scope is the connection or transaction the handle
represents — a session lock taken on one pooled connection and released on another is a bug the
interface should make impossible to express.

`IsTx()` and `Now(ctx)` sit on `Writer` for the same reason: both answer write questions. `IsTx`
is consulted by `DoTx` to choose between joining and opening a transaction, and by a repository to
decide whether it must open one before mutating. `Now(ctx)` exists so that every row written in
one unit of work carries the same timestamp — `created_at`/`updated_at` and the oplog chain's hash
input must be identical across the transaction, which per-statement `autoCreateTime` cannot
guarantee. Neither is a read concern, and putting them on `Reader` would oblige every read-only
mock to implement them.

### 3.3 `ReadWriter`

**Role.** `Reader` + `Writer`. The dependency of any repository that both reads and writes.
Satisfied by `*DB`, `*SwapSafeDB`, and every transaction-scoped handle — which is precisely what
lets a repository method run standalone or inside an orchestrator's `DoTx` with no change.

### 3.4 `TxHandler`

```go
type TxHandler func(ctx context.Context, r Reader, w Writer) error
```

The unit of work executed by `DoTx`. `r` and `w` are backed by the transaction-scoped handle and
must not escape the handler. A non-nil return rolls back; `nil` commits. Reader and Writer are
passed separately so a handler body makes explicit which statements read and which mutate.

### 3.5 `Ticketer` — per-domain sequencing (see §7.3)

**Declared and implemented in `internal/dbv2`** (`ticket.go`); ticket rows are persisted and
redeemed through `Reader`/`Writer`

**Role.** Allocates and redeems the gap-free, per-domain version numbers that order the audit
log. The implementation of `Ticketer` holds an instance of `Reader` and `Writer` that it uses to read and write tickets. 

| Method                                              | Role                                                                                                                                                                                                                                                                                                                            |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GetTicket(ctx, domain string) (*Ticket, error)`    | Read the domain's ticket row and return a reservation for version `n+1`, carrying the observed row version and the current chain head. Non-blocking and non-exclusive: concurrent callers legitimately receive the same reservation, and exactly one will redeem it. `ErrTicketNotFound` if the domain was never seeded (§7.3). |
| `RedeemTicket(ctx, t *Ticket, opt ...Option) error` | Advance the domain's ticket row to `t.Version` and set its chain head to `head`, as a compare-and-swap on the observed row version. Executes through the embedded `Writer`, so redemption commits in the caller's transaction. `ErrTicketAlreadyRedeemed` (retryable) when another transaction won the race.                    |
| `Domains(ctx) ([]string, error)`                    | Enumerate seeded domains. For auditors and operational tooling.                                                                                                                                                                                                                                                                 |

`RedeemTicket` takes the `Writer` as a parameter rather than owning a transaction: redemption
must be atomic with the data mutation and the oplog entry, and only the caller knows the
transaction. In other words, for every operation that mutate the state, the **last operation of the transaction must be `RedeemTicket` to ensure serialization of oplogs.** Oplogs are written to DB before the ticket is redeemed to **prevent dual-write inconsistencies** (in that example, ticket is redeemed -> system crashes -> oplog not written).

### 3.6 `Oplog` — audit log append and verification (see §7)

**Declared and implemented in `internal/dbv2`** (`oplog_store.go`). It is the persistence half of
the audit subsystem; it delegates entry construction, wrapping, hashing and chain checking to the `internal/oplog` package (§2.1).

**Role.** Writes audit entries inside the caller's transaction and verifies the hash chain. It
does **not** deliver, publish, or drain the log; those are application/infrastructure concerns.

| Method | Role |
|---|---|
| `Append(ctx, w Writer, t *Ticket, ops []*oplog.Operation, opt ...Option) (*oplog.Entry, error)` | Build, wrap, chain-hash and insert one entry for the operations of one transaction; redeem `t` in the same transaction. Returns the persisted entry (with its `Hash`) so a caller can anchor or log it. |
| `Read(ctx, r Reader, domain string, from, to uint32, opt ...Option) ([]*oplog.Entry, error)` | Read a version range, unwrapping payloads. Used by verification, replay, and audit tooling. |
| `VerifyChain(ctx, r Reader, domain string, from, to uint32, opt ...Option) (*oplog.ChainResult, error)` | Fetch the range and the domain head, then delegate to `oplog.VerifyChain`. `ErrDataLoss` on divergence. |
| `Head(ctx, r Reader, domain string) (uint32, *wrapping.HashBlob, error)` | The domain's current version and chain head, read from the ticket row. |

`Append` requires a `Ticket`: an entry cannot be written without a reservation, which is what
makes ordering structural rather than best-effort.

The corresponding leaf-package surface, which carries all the logic and none of the I/O:

| `internal/oplog` element                                                       | Role                                                              |
| ------------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| `Entry`, `Operation`                                                           | Value types and their proto encoding (§7.4.1)                     |
| `MarshalOperations(ops)` / `UnmarshalOperations(payload)`                      | The payload plaintext boundary (§7.4.3)                           |
| `NewOperation(value, typeName, opType, fieldMasks, nullPaths, opts)`           | Build one recorded mutation (§7.4.2)                              |
| `NewWhereClause(clause, args...)`, `MarshalArg` / `UnmarshalArg`               | Record a predicate and its bound arguments (§7.4.2)               |
| `NewEntry(domain, version, prevHash, ops, metadata, createTime)`               | Build an unencrypted, unhashed entry; `update_time` is set to `createTime` |
| `(*Entry).Encrypt(ctx, w wrapping.AEADWrapper, keyName string) error` / `(*Entry).Decrypt(ctx, w) error` | AEAD encrypt/decrypt with position bound as AAD (§7.6)            |
| `Genesis(ctx, h, domain)`, `(*Entry).ComputeHash(ctx, h)`, `MetadataHash(ctx, h, md)` — each returning `*wrapping.HashBlob` | The chain functions of §7.5, over an injected `Hasher` (§7.10) |
| `VerifyChain(ctx, h, entries []*Entry, head *wrapping.HashBlob) (*ChainResult, error)` | Verification: contiguity, successor links, tail against head |

### 3.7 `Backoff`

**Role.** The retry-delay curve consumed by `DoTx`. Mechanism supplied by the layer, choice made
by the caller.

| Element | Role |
|---|---|
| `Next(attempt int) time.Duration` | Delay before retry `attempt` (zero-indexed). |
| `ConstBackoff{Wait}` | Fixed delay. Test-friendly; the package default (20 ms). |
| `ExpBackoff{Base, Cap}` | Truncated exponential backoff with full jitter: `ceiling = min(Cap, Base << attempt)`, `delay = rand[0, ceiling)`. Defaults `Base = 20ms`, `Cap = 1s`. The production default for anything concurrent — jitter is what breaks retry-storm synchronization (#11). |

### 3.8 `CircuitBreaker`

**Role.** Fail-fast guard on **this layer's own database edge**. When the database is degraded
rather than dead (#12 gray failure), callers get an immediate `ErrUnavailable` instead of piling
up on a saturated pool.

| Element | Role |
|---|---|
| `Execute(ctx, fn func() error) error` | Run `fn` under the breaker. When open, return `ErrUnavailable` **without** calling `fn`. Records success/failure. |
| `State() CircuitState` | `CircuitClosed` / `CircuitHalfOpen` / `CircuitOpen`, for observability. |

`gorm-layer-spec.md` lists circuit breakers as out of scope; that exclusion is scoped to
breakers on *other* external dependencies, which remain the application's. A breaker in front of
the layer's own dependency is infrastructure and belongs here. Breaker thresholds and trip policy
are configuration supplied by the caller, not decided by the layer.

### 3.9 `Migrator` — schema evolution companion

**Role.** Owns the SQL side of data-shape changes, including the bootstrap rows that runtime
locking depends on.

| Method | Role |
|---|---|
| `Register(migrations ...Migration) *Migrator` | Accumulate versioned migrations (`ID`, `Migrate`, `Rollback`). `ID` must be unique and lexicographically sortable. Chainable. |
| `Migrate(ctx, opt ...Option) error` | Apply pending migrations in ascending `ID` order **under an advisory lock**, so N replicas starting together run them exactly once (#14). Idempotent. A failure halts and marks the schema dirty rather than half-applying. |
| `Version(ctx) (id string, dirty bool, err error)` | Current schema version and dirty flag, so a service can refuse to start on a dirty schema. |
| `RollbackLast(ctx) error` / `RollbackTo(ctx, id string) error` | Operational reversal. Forward-only remains the recommended production discipline; these exist for controlled recovery. |

**Seeding** is an ordinary migration that uses `INSERT … ON CONFLICT DO NOTHING` and runs under
the same advisory lock. Oplog ticket rows (§7.3) *must* be seeded this way: a row that does not
exist cannot be optimistically locked, and two nodes racing to create it lazily reintroduce the
exact race the ticket removes. Seeding is for static reference data and proxy-lock rows only —
never business data.

`WithPreMigrationHook(fn)` lets the application validate assumptions or repair a known bad state
before a migration runs. The layer invokes the hook; it contains no checks itself.

### 3.10 Concrete types

| Type | Role |
|---|---|
| `DB` | Plain `ReadWriter` over `*gorm.DB`, plus `Ping`, `Close`, `Migrator()`, `Ticketer()`, `Oplog()`. No mutex. Use in tests and single-node services. |
| `SwapSafeDB` | Embeds `*DB` and adds a `sync.RWMutex`. Every `Reader`/`Writer` method delegates under `RLock`; `Swap(ctx, *gorm.DB)` takes the exclusive lock, drains in-flight calls, replaces the handle, releases, then closes the old one. For credential rotation, replica promotion, and failover. Both types satisfy `ReadWriter`, so the choice is a deployment concern invisible to repositories. |
| `Escape(fn func(*gorm.DB, ...Option) error, opt ...Option) error` | The last-resort raw-GORM hatch on both types (read-locked on `SwapSafeDB`). Repository layer only, never the service layer. Every call site is a standing request for a first-class option; new ones require justification in review. |
| Generic helpers | `LookupBy[T]`, `LookupWhere[T]`, `FindWhere[T]`, `Create[T]`, `Update[T]`, `Delete[T]`, `DeleteWhere[T]` — compile-time type safety over the `any`-typed interface methods (Go forbids generic interface methods, so the interfaces stay `any` and remain mockable). Each accepts `Reader`/`Writer`, so it works identically against `*DB`, `*SwapSafeDB`, a tx-scoped handle, or a mock. |

**Resource contract.** The layer requires of a stored struct only GORM's `Tabler`
(`TableName() string`). Optionally, a model may implement `core.VetForWriter`
(`VetForWrite(ctx, core.WriteOp) error`), which the write path invokes automatically. No base
model, no embedded struct, and no `GetVersion()`/`GetPublicId()` contract is imposed: coupling
domain models to infrastructure types was rejected in v1 and remains rejected. Optimistic
locking is therefore parameterized by column name (§8.3) rather than by an interface.

---

## 4. Typed error vocabulary

Translating driver and SQLSTATE errors into stable meanings is one of the layer's primary jobs.
**Callers must never inspect driver strings.** Every error is matchable with `errors.Is`, carries
an `internal/errors` code, and extends the `Op` chain.

| Error | Raised when | Retryable by default | Typical caller response |
|---|---|:--:|---|
| `ErrRecordNotFound` | Zero rows for a key or predicate | no | 404 / give up |
| `ErrMultipleRecords` | `LookupWhere` predicate matched more than one row | no | Fix the predicate |
| `ErrStaleVersion` | A compare-and-swap guard matched zero rows | **yes** | Re-read and retry the unit of work |
| `ErrConflict` | Unique-constraint violation (23505) | no | Idempotent replay, or reject |
| `ErrForeignKeyViolated` | FK violation (23503) | no | Fix the precondition |
| `ErrSerializationFailure` | SQLSTATE 40001 | **yes** | Retry |
| `ErrDeadlock` | SQLSTATE 40P01 | **yes** | Retry |
| `ErrTicketAlreadyRedeemed` | Another transaction advanced the domain sequence first | **yes** | Retry the whole transaction |
| `ErrTicketNotFound` | Domain ticket row absent (not seeded) | no | Operational error — run migrations |
| `ErrInvalidArgument` | Bad model, contradictory options, vet failure | no | Reject |
| `ErrUnavailable` | Connection loss, breaker open, retries exhausted, query timeout | no (already retried) | Back off / shed load |
| `ErrDataLoss` | Chain divergence, AEAD authentication failure, corruption indicators | no | Alert; never retry |
| `ErrNotImplemented` | Capability unsupported by the active dialect | no | Choose another mechanism |
| `ErrFailedRollback` | A `ROLLBACK` / `ROLLBACK TO SAVEPOINT` itself failed | **inherited** | Treat the transaction's outcome as unconfirmed; alert |

Translation is **dialect-scoped**. `wrapError` and `classifyDriverError` take the handle's
`DBName`, and read a dialect's vocabulary only for that dialect: SQLSTATE for PostgreSQL, result
codes for SQLite, neither for `DBNameUnknown`. GORM sentinels and transport conditions (context
cancellation, `sql.ErrConnDone`, network errors) are dialect-free and classified under any name.
A classifier that tried every dialect's rules against every error would let a PostgreSQL error be
read as SQLite write contention — and since that maps to a *retryable* code, the misread would end
in a retry loop rather than an error. The table below is therefore read one column at a time, not
as a flat list.

Driver translation table:

| Condition | Error |
|---|---|
| `gorm.ErrRecordNotFound` | `ErrRecordNotFound` |
| 23505 unique violation / `gorm.ErrDuplicatedKey` | `ErrConflict` |
| 23503 / `gorm.ErrForeignKeyViolated` | `ErrForeignKeyViolated` |
| 40001 | `ErrSerializationFailure` |
| 40P01 | `ErrDeadlock` |
| 57P01, 08006, connection refused, I/O error | `ErrUnavailable` |
| 53100 disk full, corruption indicators | `ErrDataLoss` |
| SQLite `BUSY`(5) / `LOCKED`(6), read from `sqlite3.Error.Code` | `ErrSerializationFailure` (test-dialect equivalence) |
| SQLite `CORRUPT`(11) / `NOTADB`(26) / `IOERR`(10) / `FULL`(13) | `ErrDataLoss` |
| SQLite `CONSTRAINT`(19) not folded onto a GORM sentinel | `ErrInvalidArgument` |
| `gorm.ErrInvalidData`, `ErrPrimaryKeyRequired`, `ErrModelValueRequired` | `ErrInvalidArgument` |
| Already an `*errors.Error` | preserved, `Op` chain extended |
| Anything else | `ErrInternal` |

`ErrFailedRollback` is the one error that never travels alone. It is reported *joined* to the
error that ended the transaction, and carries `CodeFailedRollback` while the cause keeps its own
code, so both are readable with the ordinary predicates: `IsFailedRollback` answers "the undo may
not have happened", `IsStaleVersion` and friends still answer "here is what went wrong". Its
retryability is therefore inherited — the cause decides — which is what the "inherited" entry in
the table above means. That is deliberate: a failed rollback is almost always a connection that
died, and PostgreSQL aborts a transaction when its backend terminates, so the undo has in fact
happened and the next attempt starts clean. A caller unwilling to replay a transaction whose undo
is unconfirmed refuses it with `WithRetryable`, which sees this code like any other.

`ErrStaleVersion` must never collapse into `ErrRecordNotFound`. v1 conflated them, which makes
the central retry decision — "I lost a race, re-read" versus "this resource is gone, give up" —
unmakeable. Distinguishing them requires the layer to know whether a version guard was in effect
(`WithVersion`) and to consult rows-affected before choosing the error.

---

## 5. Write execution order

Canonical for `Create`, `Update`, `Delete`. `DeleteWhere` and `Exec` skip steps 2, 3 and 7 by
contract.

```
1. CircuitBreaker.Execute            → ErrUnavailable if open, fn not called
2. WithBeforeWrite hook              fn(ctx, r, w, value) with the TX-SCOPED r/w
                                     → non-nil return aborts the write
3. Validation                        core.VetForWriter on the model, then any
                                     WithVetForWrite fn — both skipped only under
                                     WithSkipVetForWrite; failure ⇒ vet for write error
4. Statement                         field masks / null paths / where predicates /
                                     version CAS / ON CONFLICT / locking clause /
                                     query timeout applied here
5. Outcome                           rows affected published via WithReturnRowsAffected;
                                     0 rows ⇒ ErrStaleVersion when WithVersion was
                                     supplied, ErrRecordNotFound otherwise — the code
                                     depends on whether a version guard was requested,
                                     not on why the statement affected no rows
6. Audit recording                   WithOperation fills the caller's operation
                                     descriptor, or WithOplog writes the audit entry
                                     directly (§7)
7. WithAfterWrite hook               fn(ctx, r, w, value) in the SAME transaction;
                                     a non-nil return rolls the write back atomically
```

Step 6 runs before step 7 so that an after-write hook can act on the operation descriptor
`WithOperation` just filled — batching it into an outbox, for instance. `WithOplog` cannot be
combined with `WithBeforeWrite` or `WithAfterWrite`: it is itself a fixed pair of hooks that
performs the audit write, and mixing it with caller-supplied hooks would let a hook run outside
the audited unit of work. Passing `WithOplog` together with either is `ErrInvalidArgument`.

Both hooks receive `ctx` and the transaction-scoped `Reader`/`Writer`. This is the change that
makes them useful: v1's `func(any) error` signature could not perform a transactional write, so
the transactional-outbox and in-tx-audit use cases the hooks exist for were unreachable.

**Hook contract.** Three rules govern hooks, and a caller must plan for all three.

1. **Atomicity, bounded by the database.** The hooks run in the *same transaction* as the write,
   which the layer opens for the purpose: the write succeeds only if both hooks succeed, and any
   failure rolls the whole thing back. What rolls back is what the database holds. A mutation a
   hook performs **outside** the database — a published message, a metric, an HTTP call, an
   in-memory queue — is *not* reverted, and undoing it is the caller's responsibility. The layer
   knows nothing about what the hook does.
2. **Retries are the caller's choice.** The transaction opened for the hooks is retried according
   to `WithHooksRetries(backoff, limit)`. Without it the default applies: **no retry**. Under a
   non-zero limit the hooks execute again on every attempt, which rule 1 makes consequential —
   ask for retries only when the hooks are idempotent outside the database too.
3. **Hooks may not be used inside a transaction.** On a handle for which `IsTx()` is true, passing
   either hook is `ErrInvalidArgument`. The layer would otherwise hold two retry policies at once —
   the hooks' and the enclosing `DoTx`'s — with no sound way to reconcile them: it cannot replay
   the statements the caller issued earlier, nor roll back to a point the caller did not mark.
   Hooks are therefore confined to single-statement writes (`Create`, `Update`, `Delete`) outside a
   transaction. Inside one, the equivalent effect is written directly in the `DoTx` handler, which
   is the composition the hooks are a shorthand for.

---

## 6. Transaction semantics

### 6.1 `DoTx`

```
attempt := 0
for {
    err := runInTx(ctx, handler, opts)      // begin → handler → commit/rollback
    if err == nil                      { return nil }
    if !opts.retryable(err)            { return wrap(err) }
    if attempt >= opts.retryLimit      { return wrap(err, ErrUnavailable) }
    select {
    case <-ctx.Done():                   return wrap(ctx.Err(), ErrUnavailable)
    case <-time.After(opts.backoff.Next(attempt)):
    }
    attempt++
}
```

- The layer owns the **loop**; the caller owns the **policy**. `WithRetryLimit`, `WithBackoff`
  and `WithRetryable` are all caller-supplied. The default classifier retries
  `ErrSerializationFailure`, `ErrDeadlock`, `ErrStaleVersion` and `ErrTicketAlreadyRedeemed`.
- Isolation level, when requested, is applied **before the first statement** of the transaction.
- Retry exhaustion is reported as `ErrUnavailable` wrapping the last cause; the cause remains
  reachable via `errors.Is`.
- Cancellation is never swallowed: `ctx` expiry between attempts ends the loop.
- `runInTx` issues `BEGIN` / `COMMIT` / `ROLLBACK` itself rather than through GORM's `Transaction`,
  which discards the result of `Rollback` and `RollbackTo`. A rollback that fails is logged and
  joined onto the returned error as `ErrFailedRollback` (§4); it does not end the loop on its own.

### 6.2 Joining and nested transactions

Only transactions opened by `DoTx` are of concern here.

When `DoTx` is called on a handle for which `IsTx()` is true, the default behaviour is to **join
the outer transaction**: the handler runs against the existing transaction, no `BEGIN` is issued,
no `COMMIT` is issued, and no retry loop is entered (retrying the inner body of a transaction the
caller owns is unsound — the caller's earlier statements would not be replayed). A handler error
propagates so the outer `DoTx` can roll the whole unit of work back.

Passing `WithNestedTransaction()` changes this to **always open a transaction**. Inside an
existing one that is a *nested* transaction in GORM's sense: a `SAVEPOINT` is established before
the handler and rolled back to on error, leaving the outer transaction alive. This makes an inner
failure recoverable by the caller instead of fatal to the unit of work, and the inner attempt may
therefore be retried under `WithRetryLimit`/`WithBackoff`, each attempt resuming from the
savepoint.

Nesting is left enabled in `gorm.Config` (`DisableNestedTransaction: false`, the default) at all
times, because that is what lets GORM emit the `SAVEPOINT`. The flag must not be set: `gorm.Session`
can only ever turn it *on*, never off, so a per-call override is impossible and a global `true`
would silently degrade `WithNestedTransaction` into a plain join — the inner writes surviving a
failed inner block. Whether a nested transaction is opened at all is decided by `DoTx`, not by the
GORM configuration.

Outside a transaction (`IsTx() == false`) both behave identically: `DoTx` opens a real
transaction and `WithNestedTransaction` has no effect.

This is what makes the layering in [`README.md`](./README.md) realizable — an orchestrator owns
the transaction and retry boundary, and repository methods enlist in it rather than
double-committing.

---

## 7. Audit and operation log (oplog)

The oplog is the ordered, tamper-evident record of every storage mutation. It serves three
purposes: **audit** (what changed, by whom, when), **verification** (has the history been
altered), and **replication/replay** (rebuild a state from a previous state plus the entries
between them). It is also the transactional-outbox write point: an entry commits atomically with
the data it describes, so the layer never dual-writes (#1).

Boundary's oplog is the structural reference — a proto-encoded queue of operations, wrapped with
envelope encryption, ordered by a per-aggregate ticket acting as a proxy optimistic lock. This
specification keeps that skeleton and changes three things: the operation queue is chained
(§7.5), the ticket also carries the chain head (§7.3), and integrity comes from the chain plus
AEAD rather than from a per-entry MAC (§7.6).

> **Future work.** The entry structure specified here is deliberately minimal and is expected to
> be revisited against how mature cloud-native systems implement audit logging. That evaluation
> is explicitly **not** part of this specification (§10).

### 7.1 Requirements

| # | Requirement | Consequence in this design |
|---|---|---|
| R1 | One entry per **transaction**, describing every mutation it performed, in order | Entry payload is a queue of `Operation`s, not a single mutation |
| R2 | Total order within a shard, gap-free | Ticket-allocated `version`, `1..n`, unique per domain |
| R3 | Tamper-evidence over the *sequence*, not just each record | Hash chain over `prev_hash` (§7.5) |
| R4 | Confidentiality of operation payloads at rest | AEAD envelope wrapping (§7.6) |
| R5 | Atomicity with the data change | Entry insert and ticket redemption use the caller's `Writer` |
| R6 | Independent domains | Per-domain sequence and chain; optionally per-domain tables (§7.2) |
| R7 | Replayable | Operations carry op type, resolved type name, encoded value, field masks, null paths, and the write options that changed what the statement did (§7.4.2) |
| R8 | Verifiable by a component with no write authority | Verification needs only `Reader` + the unwrapping key |

### 7.2 Domain sharding

**Every oplog construct is sharded by domain.** A *domain* is an application-chosen string
naming a group of resources whose mutations must be totally ordered relative to each other —
initially one domain per package (`key`, `provider`, `policy`, …), since transactions are expected
to stay within a package boundary. The default is `global`.

Sharding is not an optimization; it is a correctness and independence boundary:

- **Mutual exclusion is per domain.** Ticket redemption is a compare-and-swap on *that domain's*
  ticket row only. Two transactions in different domains never contend, never serialize against
  one another, and never cause each other's retries. A single global sequence would make every
  write in the system contend on one row.
- **Ordering is per domain.** `version` is unique and gap-free *within* a domain. There is no
  cross-domain order, and none is implied. An application that needs two resource types ordered
  together must place them in the same domain — which is why `Key` and `KeyVersion`, written
  atomically by the same repository, share the `key` domain.
- **The chain is per domain.** Each domain has its own genesis, its own hash chain, and its own
  head, so a shard can be verified, replayed, replicated, retained, or restored entirely
  independently of the others.

Physical layout, can be sharded per domain (add suffix `_<domain>` to the table names). By default, no suffix and no sharding.

| Table | Contents |
|---|---|
| `oplog_entries` | The oplog entries |
| `oplog_metadata` | Key/value metadata rows referencing entries |
| `oplog_tickets` | Exactly one row per domain: the domain's sequencer and chain head |

**Sharding (optional).** Splitting these tables per domain — same schema, a `_<domain>` suffix — makes a domain self-contained: its entries, sequence position and head hash travel and are restored together. Row-level separation in the shared tables already gives the mutual exclusion and the independent chain that R6 requires, so sharding buys operational independence only. It is a migration performed by the DB layer or above, not a runtime behaviour of the audit path, which addresses whatever table `WithTableName` names.
Domains are created by migration, never at runtime (§7.3). The set of domains is therefore a deploy-time decision and `Ticketer.Domains` is authoritative.

### 7.3 Ticketing

The ticket is a **proxy optimistic lock**: a single row per domain whose version *is* the
domain's sequence counter and whose head hash *is* the domain's chain head.

```
oplog_tickets
  id             serial      primary key
  domain         text        not null unique  -- one row per domain
  version        int         not null         -- last redeemed entry version; 0 when empty
  prev_hash      bytea       not null         -- hash of entry `version`; genesis when 0
  hash_algorithm text        not null         -- crypto-agility marker
  create_time    timestamptz not null
  update_time    timestamptz not null
```

Protocol, per transaction:

1. **Begin** the transaction (`DoTx`).
2. **`GetTicket(ctx, domain)`** — reads the row and returns
   `Ticket{Domain, Version: row.version, PrevHash: row.prev_hash, ObservedVersion: row.version}`.
   This is a plain read: it takes no lock, blocks nobody, and two concurrent transactions
   legitimately receive the same reservation.
3. **Execute** the mutations, collecting `Operation`s (via `WithOperation`).
4. **`Oplog.Append(ctx, w, ticket, ops)`** — wraps the payload, computes `hash` from
   `ticket.PrevHash`, inserts the entry, and calls
   **`RedeemTicket(ctx, w, ticket, entryHash)`**, which executes
   `UPDATE oplog_tickets SET version = t.Version+1, prev_hash = $head WHERE domain = t.Domain AND version = t.Version`.
   Zero rows affected ⇒ `ErrTicketAlreadyRedeemed`. The `domain` predicate is what makes the CAS address the right row now that the primary key is a surrogate `id` rather than the domain.
5. **Commit.** On `ErrTicketAlreadyRedeemed` the transaction rolls back and `DoTx` retries the whole unit of work — which re-reads the ticket and re-chains onto the winner's entry. The default retry classifier treats it as retryable.

Properties this yields: `version` is gap-free because it only ever advances by exactly one, from
an observed value, under CAS; the entry and its sequence advance commit together, so a crash
cannot leave a numbered hole or an unlinked entry; and the unique index on
`(domain, version)` in `oplog_entries` is a second, independent guard against a double
assignment.

**Seeding is mandatory and is a migration.** For each domain, a migration inserts
`(domain, version = 1, prev_hash = genesis(domain), hash_algorithm)` with
`ON CONFLICT DO NOTHING`, under the migration advisory lock (§3.9). A ticket row that does not exist cannot be optimistically locked; lazily creating it at runtime reintroduces the seeding race (#14). `GetTicket` on an unseeded domain returns `ErrTicketNotFound` and must not create the row.

### 7.4 Entry structure

```
oplog_entries
  public_id          text        primary key   -- prefixed ULID, "opl_…"
  domain             text        not null      -- unique(domain, version)
  version            int         not null      -- ticket-allocated; unique(domain, version)
  create_time_ns     bigint      not null      -- Unix ns UTC; from Writer.Now(ctx), NOT db-defaulted
  update_time_ns     bigint      not null      -- Unix ns UTC; equals create_time_ns at creation
  prev_hash          bytea       not null      -- hash of version-1, or genesis
  hash               bytea       not null      -- see §7.5
  hash_algorithm     text        not null      -- e.g. "SHA-256"
  aead_ciphertext    bytea       not null      -- AEAD-wrapped, proto-encoded Operations
  aead_key_name      text        not null      -- wrapping key name that produced `aead_ciphertext`
  aead_key_version   int         not null      -- wrapping key version that produced `aead_ciphertext`
  aead_metadata      bytea                     -- provider output needed to decrypt (§7.10)
```

```
oplog_metadata
  id             bigserial   primary key
  oplog_entry_id text        not null      -- FK → oplog_entries.public_id, CASCADE
  key            text        not null
  value          text        not null
                                            -- unique(oplog_entry_id, key)
```

The unique constraint is on the **pair** `(oplog_entry_id, key)`, not on `oplog_entry_id` alone:
an entry carries one value per key and as many keys as the caller attaches. 

`create_time_ns` is supplied by the layer from `Writer.Now(ctx)` and is a hash input. It does not define oplog ordering: **ordering is by
`version` alone.**

Both timestamps on this table are **`bigint` Unix nanoseconds, not `timestamptz`**, because both are hash inputs and one of them is also bound into the AEAD's AAD. Storing them as timestamps would delegate their precision to the dialect, and the dialects disagree (§7.6). The conversion to and from `time.Time` belongs to the application layer, which is the only place that knows it is dealing with a time at all. The rule that separates this table from the rest of the schema is short enough to state once: **a timestamp that is hashed is stored as an integer; a timestamp that is merely recorded is stored as a timestamp.** Ticket rows, and every other table, keep `caas.timestamp.v1.Timestamp`. The cost is SQL ergonomics — an epoch integer does not compare against `now() - interval '7 days'` and reads as a bare number in `psql` — which this table can afford: ordering is by `version`, and retention drops a version prefix rather than a time range.

Entries and their metadata are **append-only**. The `update_time_ns` exists if needed in future use-cases, however, the layer currently offers no method to update or delete an entry. Update/Deletion of entries may happen if oplog entries are re-encrypted (eg. algorithm migration). Retention (dropping a whole shard prefix) is an operational action performed outside the layer and, once the chain is anchored externally, recorded as such.

The payload plaintext is a proto-encoded operation queue (`Operations`). Operations are ordered within the queue in the order the layer executed them, and the queue is sealed when the entry is built. Their structure is specified in §7.4.1.

### 7.4.1 Functional architecture of the audit types

The audit subsystem has five value types. Each exists as a proto message under
`proto/server/store` (the persisted schema) and as a Go type in `internal/oplog` that wraps it and carries the behaviour. The split is the one §2 draws: **proto owns the encoding, Go owns the logic.** A type gets a proto definition if and only if it crosses the persistence boundary — the payload is bytes read back later, possibly by a different binary, so its shape must be a declared, field-numbered, forward-compatible schema rather than "whatever the Go struct looked like at the commit that wrote the row". In-memory types (`dbv2.Option`, `dbv2.OnConflict`, `dbv2.LockMode`, the hook signatures) stay Go-only; the proto `OnConflict` is not a replacement for `dbv2.OnConflict` but the recorded shadow of it, and the layer converts one to the other when it fills an operation.

| Type | Represents | Persisted as |
|---|---|---|
| `Entry` | One atomic mutation of the storage — a whole transaction — sequenced within a domain and chained to its predecessor | A row in `oplog_entries` |
| `Metadata` | Queryable key/value context on an entry (actor, request id, scope). Not part of the payload; hashed into the entry (§7.5) | A row in `oplog_metadata` |
| `Operations` | The ordered, sealed queue of the mutations one entry describes | The entry's payload plaintext, before AEAD wrapping |
| `Operation` | One successful mutation performed through the `Writer` | An element of the queue |
| `OperationOptions` | The write options of that mutation that materially change what it did | A field of `Operation` |

`Entry` and `Metadata` are storage-shaped and specified above. `Operation` is the type that carries
the replay contract (R7), and is specified next.

### 7.4.2 `Operation` — recording a `Writer` mutation

**Coverage contract.** `Operation` must be able to describe **any** write the `dbv2` `Writer`
performs: `Create`, `Update`, `Delete`, and `DeleteWhere`. Reading the operations of an entry, and
nothing else, must be enough to reproduce the mutation the transaction performed.

Two `Writer` methods are outside this contract, deliberately:

- **`Exec`** — a raw DML statement. The layer cannot know what rows it touched or what shape they had, so recording an audit entry for it is the *caller's* responsibility, not the layer's.
- **`Escape`** — the raw-GORM hatch. It bypasses the write choke point entirely; auditing what happens inside it is part of the cost the caller accepts when reaching for it (§3.10).

**Only successful mutations are recorded.** A statement that affected no row produces no
`Operation` at all: a compare-and-swap that lost, a guard predicate that did not match, an
`ON CONFLICT DO NOTHING` that absorbed a duplicate. This is not an incidental property — it is what lets the recorded form omit every option whose only power is to *prevent* the write (see the options table below).

| Field | Role |
|---|---|
| `op_type` | `CREATE` / `UPDATE` / `DELETE` |
| `type_name` | The mutated resource, set by the layer to the **resolved** table name, i.e. after any `WithTableName` override |
| `value` | Proto-encoded resource value (see below) |
| `field_mask_paths` | Columns written (from `WithFieldMasks`) — replay of an `UPDATE` is wrong without it |
| `set_to_null_paths` | Columns explicitly nulled (from `WithNullPaths`) |
| `options` | The recorded write options (`OperationOptions`); absent when none were in effect |

`value` is the resource the mutation produced or removed:

| `op_type` | `value` |
|---|---|
| `CREATE` | The inserted row |
| `UPDATE` | The row **after** the update |
| `DELETE` (`Writer.Delete`) | The deleted row, keyed by its primary key |
| `DELETE` (`Writer.DeleteWhere`) | Empty — a predicate delete has no single value, and is described by `options.where` instead |

That `UPDATE` records the *post-update* row is what makes the version guard disappear from the
record: the new version is in the value.

The recorded value must have a **proto representation**. `Writer` takes `value any`, so the model reaching the audit path has not been narrowed, and `NewOperation` accepts `any` for the same reason; the requirement is therefore checked at record time and a value that is not a `proto.Message` is `ErrInvalidArgument`. Future version may relax this condition (e.g. by defining a custom encoding for `value`). **NOTE**: a nil value is not an error: it is expected when the statement does not have an associated value (e.g. statements with predicates such as delete where, where the `typeName` describes the table and the `where` predicate the condition for deletion).

#### Which options are recorded, and why

| Option | Recorded | Reasoning |
|---|:--:|---|
| `WithFieldMasks` / `WithNullPaths` | yes, own fields | Replay of a partial update is wrong without them; a full-row replay would clobber columns the original left alone |
| `WithTableName` | yes, folded into `type_name` | The override *is* the target; recording the model's default name would replay against the wrong table |
| `WithOnConflict` | only when the action is `DO UPDATE` | `DO UPDATE` turns an insert into an update of the named columns — a different mutation, so the target columns and conflict columns must be recorded. `DO NOTHING` either inserts (replayable as a plain insert) or affects no row (no `Operation`), so it is invisible either way |
| `WithWhereClause` on `DeleteWhere` | **yes, required** | The operation carries no value; the predicate is the *only* description of what was removed |
| `WithVersion` / `WithVersionColumn` | no | **Contract: the version is always read from the payload.** The guard can only make the statement fail, and a failed statement yields no `Operation`; when it succeeds, the post-update version is already in `value` |
| `WithWhereClause` on `Update` / `Delete` | no | Those address at most one row, identified by the primary key in `value`. A predicate that matched changes nothing about the outcome; one that did not match produces no `Operation` |
| `WithReturnRowsAffected`, `WithQueryTimeout`, `WithSkipDefaultTransaction`, `WithLockForUpdate` | no | Observability, deadlines, and locking discipline. None of them changes the resulting rows |
| `WithBeforeWrite` / `WithAfterWrite` / `WithVetForWrite` / `WithSkipVetForWrite` | no | Admission control around the write. Whatever a hook itself wrote to the database is its own `Operation` |
| `WithDomain`, `WithOplogMetadata`, `WithOplogKeyName` | no | Properties of the *entry*, not of a mutation within it |

The organizing rule: **an option is recorded when it changes what the successful statement did, and omitted when it could only have stopped it from happening.**

### 7.4.3 The payload plaintext boundary

The operations of a transaction are an ordered **FIFO sequence**, and protobuf preserves the order of a repeated field, so position carries the execution order on its own: no sequence number is recorded per operation, and no queue container type exists. `Operations` is the `repeated Operation` message and nothing more.

What does need to exist is a single boundary where that sequence becomes the payload plaintext:

| Function | Role |
|---|---|
| `MarshalOperations(ctx, ops []*Operation) ([]byte, error)` | Encode the sequence into the payload plaintext. `ErrInvalidArgument` on a nil element; a nil or empty slice is valid and encodes to an empty payload |
| `UnmarshalOperations(ctx, payload []byte) ([]*Operation, error)` | Decode a payload back into the operations it records, in execution order. `ErrDataLoss` if it does not parse |

#### Representing a `WhereClause`

A recorded predicate is the clause text — a plain string, verbatim as the caller supplied it, including its `?` placeholders — plus its bound arguments in placeholder order. The arguments are the hard part: `WithWhereClause` takes `args ...any`, and `any` has no proto counterpart.

Each argument is recorded as a `QueryArg`, a `oneof` whose value space is that of
`database/sql`'s **`driver.Value`** — the normalized form every argument is reduced to before it reaches the driver, and therefore the form GORM itself ends up passing down — plus a list case:

| Go value | `QueryArg` case |
|---|---|
| `nil` | `null_value` |
| `bool` | `bool_value` |
| `int`, `int8` … `int64` | `int_value` |
| `uint`, `uint8` … `uint64` | `uint_value` |
| `float32`, `float64` | `double_value` |
| `string` | `string_value` |
| `[]byte` | `bytes_value` |
| `time.Time` | `time_value` (`google.protobuf.Timestamp`) |
| any other slice or array | `list_value` — `QueryArgList`, the same representation element-wise |

Three choices deserve their reasons.

**Why the `driver.Value` space.** It is the exact set of things that can actually reach the database. Anchoring the recorded space to it means the schema is closed and total: there is no argument the layer can legitimately bind that the record cannot express, and no recorded case that could not have been bound. A wider space would admit values that never replay; a narrower one would force a lossy widening.

**Why `int_value` and `uint_value` are separate cases.** A `uint64` above `math.MaxInt64` does not survive a trip through `int64`. Keeping the unsigned case distinct is what makes the round trip total rather than nearly total.

**Why a `oneof` and not `structpb.Value` or `google.protobuf.Any`.** `structpb.Value` covers only null, bool, double, string, list and struct: it cannot hold an `int64` above 2⁵³ without silent precision loss, cannot distinguish `[]byte` from a base64 string, and has no `time.Time`. For an audit record those are not cosmetic gaps — they are cases where the replayed predicate selects different rows than the original. `Any` would preserve the types, but it makes the recorded space open-ended (any message at all is well-formed), pushes validation to read time, and costs a type URL per argument. A closed `oneof` states the contract in the schema itself.

**Why a slice becomes a list rather than being flattened.** This follows GORM's own argument interpretation: GORM binds one `?` per argument, except that a slice argument is expanded into a parenthesized `IN (?, ?, …)` group. Preserving the nesting keeps the recorded argument list aligned with the placeholders in the recorded clause, so clause and arguments replay together unchanged. Flattening would desynchronize them.
The layer is responsible for reducing every argument it accepts to one of these representations. An argument outside the set — a custom `driver.Valuer`, an arbitrary struct, a map — is **rejected when the operation is recorded**, with `ErrInvalidArgument`. Recording an argument the layer cannot faithfully represent would produce an operation that looks complete and is unreplayable, which is strictly worse than refusing it.

### 7.5 Chain hashing

Per-entry integrity alone detects edits but not deletion, truncation, or reordering — the threats that actually matter for an audit log. Tamper-evidence is therefore a property of the *sequence*: each entry commits to its predecessor.

```
genesis(domain)  = H( 0x00 ‖ lp("citius.oplog.genesis.v1") ‖ lp(domain) )

hash             = H( 0x01
                    ‖ lp(domain)
                    ‖ be64(version)
                    ‖ prev_hash
                    ‖ be64(create_time_ns)
                    ‖ be64(update_time_ns)
                    ‖ lp(aead_key_name) ‖ be32(aead_key_version)
                    ‖ lp(aead_metadata)
                    ‖ lp(aead_ciphertext)
                    ‖ metadata_hash )

metadata_hash    = H( 0x03 ‖ Σ over pairs sorted by (key, value) of lp(key) ‖ lp(value) )
```

**All AEAD fields are hash inputs.** `aead_key_name`, `aead_key_version`, and `aead_metadata` describe how the ciphertext was produced, and everything needed to reconstruct the `CiphertextBlob` for decryption (§7.10). Leaving any of them outside the hash would let an edit to a key version or a provider nonce pass verification unnoticed by a party holding no key — which is precisely the R8 property the chain exists to give. Tampering with one of them would otherwise surface only as a decryption failure, indistinguishable from corruption and invisible to a verifier that never decrypts.

**`update_time_ns` is a hash input; it is not in the AAD.** The entry is append-only today, but the
design deliberately leaves room for chains built in *chunks* — every N entries a head is created
and anchored with an asymmetric signature — where a legitimate re-wrap rewrites a bounded segment
rather than the whole history, and append-only becomes a per-chunk property rather than a
table-wide one. Keeping `update_time_ns` hashed means such a rewrite is recorded rather than silent.
Keeping it out of the AAD means a previous hash update does not require re-wrapping.

**Re-wrapping requires re-chaining, but only re-chaining.** The chain covers the ciphertext, so
re-encrypting an entry changes its `hash` and invalidates every successor's `prev_hash`: the chain
from that entry onward must be recomputed. It does **not** have to be re-encrypted, because the AAD
binds position and creation time but not `prev_hash` (§7.6) — the successors' ciphertexts stay valid
under their unchanged AADs. Re-chaining is therefore a rehash of the suffix, not a
decrypt-and-re-encrypt of it. That is a real operation — an algorithm or provider retirement (§7.9) forces it
— and it is, by construction, byte-for-byte indistinguishable from an adversary rewriting history.
Only an external anchor makes the two distinguishable, which is why chunked chains with signed,
anchored heads are the shape this design leaves room for, and why unanchored re-chaining must be an
operationally recorded event.

`version` is a `uint32` on the wire and in the database, but is hashed as `be64`. The fixed 64-bit width is deliberate: widening the column later is then a schema change that leaves every existing hash valid, whereas hashing `be32` would tie the chain function to the current column width permanently. The entry `id` is deliberately **not** a hash input — it identifies the row, while `(domain, version)` identifies the entry's position, and only position needs to be authenticated.

`lp(x)` is `be32(len(x)) ‖ x` — length-prefixing every variable-length field so no two distinct inputs can produce the same byte stream. The leading tag byte gives domain separation between genesis, entry, and metadata hashing. `H` is SHA-256; `hash_algorithm` records it in every row so the function can be migrated without re-interpreting old entries.

The chain covers the **ciphertext**, not the plaintext: verification, and detection of truncation or reordering, therefore require no decryption key (R8). Someone holding only the `Reader` can prove the history is intact without being able to read it.

`prev_hash` for `version = 1` is `genesis(domain)`. The domain's ticket row holds the
`hash` of the newest entry, so verification compares a recomputed chain against a value
maintained by a *different* row under CAS — an inconsistency between the two is itself evidence.

**What this does and does not give.** Recomputing `from..to` and matching each successor's
`prev_hash` detects any edit, deletion, or reordering **inside** the verified range, and matching the recomputed tail against the ticket head detects a truncated tail. It does **not** stop an adversary with write access to both the entries and the ticket row from rewriting a consistent alternate history, and it does not by itself detect tampering — it makes tampering *detectable* by a monitor that verifies over time. Closing that gap requires periodically signing the head and anchoring it outside the trust boundary; that is deliberately out of scope here (§10).

### 7.6 AEAD wrapping

The payload is protected by **envelope encryption only**. The per-entry MAC of v1 is removed: it provided edit detection that the chain now provides at the correct granularity, it added a second key-management path, and a MAC proves nothing to a third party who holds the same key. Integrity comes from the chain; confidentiality comes from AEAD; the composition is encrypt-then-hash.

```
aead_ciphertext = Encrypt( keyName,
                           plaintext = proto(Operations),
                           aad       = 0x02 ‖ lp(domain) ‖ be64(version)
                                            ‖ be64(create_time_ns) )
```

Binding `version` into the AAD means a ciphertext lifted from one entry and pasted into another fails authenticated decryption, independently of the chain. That matters because the chain alone does not stop it: the hash is unkeyed, so an adversary with write access to the entries table can transplant a ciphertext and recompute a consistent hash. Forging the AAD binding instead requires the encryption key, which is not in the database. The two mechanisms therefore cover different adversaries — the chain catches deletion, reordering and truncation; the AAD catches transplant-with-rehash — and neither subsumes the other. The AAD also protects the path where `Oplog.Read` decrypts a range without `VerifyChain` having run first, where it is the only binding in force.

#### What the AAD covers, and why that line

The AAD is the **keyed** half of the entry's protection, so a field belongs in it when a lie about that field, told by someone who can write the table but does not hold the key, would still be believed. Everything else is protected by the chain alone, which that adversary can recompute.

| Field | In AAD | Reasoning |
|---|:--:|---|
| `domain`, `version` | yes | The entry's position. Without them a ciphertext can be transplanted and the moved copy re-hashed into a chain that verifies |
| `create_time` | yes | The entry's claim about *when*. A timestamp rewritten and re-hashed would otherwise decrypt cleanly, leaving the log readable and wrong — worse, for an audit record, than visibly broken |
| `prev_hash`, `update_time` | **no** | See below |
| metadata | no | Chain-protected only. See the asymmetry noted below |

**`prev_hash` is deliberately excluded, and this is a change from the earlier design.** Including it bound a ciphertext to its chain context, which is a genuine but small benefit: an isolated stolen ciphertext becomes less useful. The cost is disproportionate. Re-chaining *changes* `prev_hash` for every entry after the one that moved, so with `prev_hash` in the AAD a re-wrap of a single entry would invalidate the AAD of the entire suffix — forcing every downstream entry to be decrypted and re-encrypted, not merely re-hashed. With it excluded, a re-chain is a pure rehash of the suffix. Since `(domain, version)` is already unique, dropping `prev_hash` costs nothing in transplant resistance. Same goes for `update_time_ns`: the AEAD must not be re-wrapped if the `previous_hash` changes.

**A known asymmetry.** Entry metadata — actor, request id — is a hash input via `metadata_hash` but is *not* in the AAD, so "who did this" is protected only by the unkeyed chain while "when" and "where" are protected by the key. That is a deliberate, and debatable, line: metadata is caller-defined and open-ended, and binding it into the AAD would make every key of it immutable and require it to be reproduced byte-for-byte at decryption. Revisiting it is a candidate for the hardening work of §10.

**Exactness is structural, not a discipline.** `create_time_ns` appears in both the AAD and the hash as `be64`, so the value bound at encryption, the value hashed, and the value persisted must be the same value — bit for bit, on every driver, forever. That is why the column is a `bigint` of Unix nanoseconds rather than a `timestamptz` (§7.4): a timestamp column delegates precision to the dialect, and the dialects disagree. PostgreSQL `timestamptz` keeps microseconds, MySQL `DATETIME` without `(6)` keeps seconds, SQLite round-trips full nanoseconds. An entry written under one and verified under another would fail to decrypt *and* report a hash mismatch, and — worst of all — a test suite on SQLite would never see it. An integer removes the failure mode instead of documenting a truncation rule someone has to remember.

Decryption failure surfaces to an oplog caller as `ErrDataLoss`, never `ErrInvalidArgument` — a payload that will not authenticate is a data-integrity event. The wrapper itself reports the generic `CodeUnwrapping`; the translation happens at the audit layer's boundary (§7.10).

The wrapper is supplied at construction by `WithOplogWrapper` and is **required for any oplog write**: `WithOplog` or `Append` without a configured wrapper is `ErrInvalidArgument`, not a silent plaintext write. `WithOplogKeyName` names the key the wrapper should use and may be overridden per operation for rotation windows; `aead_key_name`, `aead_key_version` and `aead_metadata` are recorded per entry so entries written under a retired key remain readable. Key management, rotation schedules, and the KMS integration itself are outside the layer.

### 7.7 Write flow and the two styles

Two ways to produce entries; both go through a ticket.

**Per-transaction (recommended default).** Each write records its operation via
`WithOperation`; the caller appends one entry for the whole unit of work.

```go
err := rw.DoTx(ctx, func(ctx context.Context, r db.Reader, w db.Writer) error {
    t, err := tk.GetTicket(ctx, "key")
    if err != nil { return err }

    var opKey, opVer oplog.Operation
    if err := w.Create(ctx, key,        db.WithOperation(&opKey)); err != nil { return err }
    if err := w.Create(ctx, keyVersion, db.WithOperation(&opVer)); err != nil { return err }

    _, err = ol.Append(ctx, w, t, []*oplog.Operation{&opKey, &opVer},
        db.WithOplogMetadata(map[string]string{"actor": actorID, "request_id": reqID}))
    return err
}, db.WithBackoff(db.ExpBackoff{Base: 5 * time.Millisecond, Cap: time.Second}))
```

This preserves the transaction boundary in the log, which per-mutation entries destroy — the `Key` + `KeyVersion` case that motivated the design (see [`README.md`](./README.md)).

**Per-mutation (convenience).** `WithOplog()` on a single write makes the layer acquire the ticket, build a one-operation entry, append, and redeem — all in the write's transaction. Use it only for genuinely single-mutation transactions. `WithOplog` and `WithOperation` on the same call are contradictory and yield `ErrInvalidArgument`.

### 7.8 Verification and replay

Verification is split along the §2.1 line, and the split is deliberate — the fetch is trivial, the check is not:

- `oplog.VerifyChain(ctx, h, entries, head)` — **no database**. Recomputes `hash` for each entry
  through the injected `Hasher`, checks that each entry's `prev_hash` equals its predecessor's
  recomputed hash, checks version contiguity, and checks the last recomputed hash against `head`
  when the range ends at the domain head. Returns a `ChainResult` reporting the range verified, the
  recomputed head, and the first divergent version if any; divergence is `ErrDataLoss`. It is not a
  *pure* function — the `Hasher` may reach a provider (§7.10) — but it touches no storage and takes
  no `Reader`, so a stub `Hasher` is all its adversarial test vectors require.
- `Oplog.VerifyChain(ctx, r, domain, from, to)` — reads the entry range and the ticket head through the `Reader` and delegates. A verifier therefore needs only read authority, an needs the unwrapping key only if it also wants to *read* operations: the chain covers ciphertex (§7.5), so detecting edits, deletions, reordering and tail truncation requires no decryption.

#### `ChainResult`

```go
// ChainResult reports what a chain verification actually covered and what it
// found. It is returned on success and on divergence alike.
type ChainResult struct {
    // Domain the range belongs to.
    Domain string

    // From, To are the version bounds actually verified, which may be narrower
    // than requested when the range ends early.
    From, To uint32

    // Verified is the number of entries checked.
    Verified int

    // Head is the recomputed hash of the last entry in the range.
    Head *wrapping.HashBlob

    // HeadMatched reports whether Head equalled the domain's ticket head. False
    // when the range does not end at the domain head — check EndsAtHead before
    // reading anything into it.
    HeadMatched bool

    // EndsAtHead reports whether To was the domain's current version, i.e.
    // whether a tail-truncation check was possible at all.
    EndsAtHead bool

    // DivergedAt is the version of the first entry that failed, and Divergence
    // says how. Zero and DivergenceNone when the range verified cleanly.
    DivergedAt uint32
    Divergence DivergenceKind
}

type DivergenceKind int

const (
    DivergenceNone DivergenceKind = iota
    DivergenceHashMismatch  // recomputed hash ≠ stored hash: the entry was edited
    DivergenceBrokenLink    // prev_hash ≠ predecessor's hash: an entry was replaced
    DivergenceVersionGap    // non-contiguous versions: an entry was deleted
    DivergenceHeadMismatch  // tail ≠ ticket head: the chain was truncated
)
```

Three properties of this shape are load-bearing.

**The result is returned alongside the error, not instead of it.** Divergence is `ErrDataLoss`, but
an operator's next question is always *where, and how*, and re-running verification over a large
range to find out is wasted work.

**`DivergenceKind` distinguishes the four tamper signatures the chain can actually tell apart** —
edit, replacement, deletion, truncation. Each points at a different response, so collapsing them
into a boolean would discard the most useful thing verification learns.

**`EndsAtHead` exists so `HeadMatched` cannot be misread.** Verifying a mid-range window cannot
check the tail at all; without the flag, `HeadMatched: false` would read as tampering where it means
"not applicable".

**Verification stops at the first divergence.** That is what an alert needs, and it keeps the result
a single point rather than a set. Collecting every divergence in the range is a straightforward
future improvement — `Divergence` becomes a slice and the loop stops short-circuiting — and a caller
that wants more today can re-verify the suffix after the reported version.

Replay is an application concern: the layer exposes `Read` (which unwraps payloads and returns ordered operations) and stops there. It provides no apply-to-target machinery, no replication transport, and no drain/publish loop.

### 7.9 Non-goals for the audit subsystem

Merkle trees and inclusion/consistency proofs; external anchoring, witness cosigning, or WORM export; digital signatures and non-repudiation; forward-secure key ratcheting; log delivery, publication, or consumer dedup; retention policy. Each is a real requirement for a hardened audit system, and each is deferred deliberately (§10) rather than half-implemented.

---

### 7.10 The crypto seams: `AEADWrapper` and `Hasher`

Both interfaces live in `internal/wrapping` and are injected at DB construction — `WithOplogWrapper`
and `WithHasher` (§8.1). Neither the `oplog` nor the `dbv2` package names an algorithm, a key, or a
provider anywhere in its code. **That is the point of both seams:** an audit log outlives the
cryptography that protected it, so the algorithm in force must be a deployment decision, never a
constant compiled into the layer that happens to be writing entries this year.

#### `AEADWrapper`

```go
Encrypt(ctx, keyName string, plaintext, aad []byte) (*CiphertextBlob, error)
Decrypt(ctx, blob *CiphertextBlob, aad []byte) ([]byte, error)
```
`CiphertextBlob` carries the ciphertext plus everything needed to open it again: `KeyName`,
`KeyVersion`, and the provider-specific `ProviderOutput`. **The entry row is that blob, persisted** —
`aead_ciphertext`, `aead_key_name`, `aead_key_version`, and `aead_metadata` (the encoded
`ProviderOutput`) map one-to-one onto its fields, and the audit path does nothing more than take the
blob apart on write and reassemble it on read. No field is stored twice, and no field of the blob is
discarded.

Neither the algorithm nor the provider appears in the blob or on the row, because **a key version
determines both**. Storing either would be storing derived data in a hashed, append-only row, where
it can drift from the key registry with nothing to detect the drift. The operational question this
seems to cost — *which entries are protected by an algorithm that has just been banned or broken?* —
is answered in two indexed steps by a background process: find the key versions bound to that
algorithm or provider, then find the entries carrying those versions. Entries so identified must be
re-wrapped, which forces the chain to be recomputed from the earliest of them (§7.5).

Rotation therefore needs no special handling: `Decrypt` reads the key name and version *from the
blob*, so an entry written under a retired key version stays readable while new entries use the
current one. `keyName` is a per-call argument to `Encrypt` — supplied by `WithOplogKeyName` — the wrapper is not bound to a key.

The provider is **not** recorded on the entry, and neither, strictly, need the algorithm be: a key
version determines both. See §7.9 for why one of them is nevertheless kept as a column.

#### `Hasher`

```go
Hash(ctx, data []byte) (*HashBlob, error)
Verify(ctx, blob *HashBlob, data []byte) error
```

The contract is deliberately asymmetric, and the asymmetry is what makes hash migration work:

- **`Hash` writes with one algorithm** — whatever the configured instance uses (say SHA-512). There is no algorithm parameter, because the writer never has a legitimate reason to choose one per call.
- **`Verify` reads many.** It takes the `HashBlob`, whose `AlgorithmName` names the algorithm that produced the hash, and verifies under *that* algorithm. This is what lets a chain written under SHA-256 still verify after the deployment has moved to SHA-512, and it is why `hash_algorithm` is stored on every entry.

Chain verification therefore calls `Verify`, never `Hash`-and-compare: re-hashing a historical entry
with today's algorithm would fail on every entry written before the migration.

**The cost, accepted deliberately.** `Hash` and `Verify` take a `ctx` and return an error, so the
implementation may be remote. Three consequences follow, and all three are the price of not
hardcoding the algorithm:

- The chain functions of §7.5 are not pure. They take `(ctx, Hasher)` and return errors.
- `VerifyChain` over a range is one `Verify` call per entry, so verifying a large range may be I/O-bound. Range size is the caller's decision (`from`, `to`).
- Tests substitute a stub `Hasher`. The functions remain storage-free, which is the property §2.1 actually needs; purity was a means to it, not the requirement itself.

#### Error translation at the boundary

Both interfaces are generic: they serve any caller, not just the audit log, and report
`CodeWrapping` / `CodeUnwrapping` for a failed encrypt / decrypt and `CodeDataLoss` for a hash
mismatch. The audit layer translates on the way out — **a payload that will not decrypt or a hash
that will not verify is `ErrDataLoss` to an oplog caller** (§4), because in this context it is an
integrity event and never a caller mistake. The wrapper should not have to know that; the oplog
layer does.

## 8. Options

`Option` is `func(*options)`. Construction options are resolved once by `Open`/`NewSwapSafe` and
frozen on the handle; all others are resolved per call. Every interface method documents the
options that apply to it; an option a method does not use is silently ignored, not an error.
Only combinations of *mutually incompatible* options are rejected with `ErrInvalidArgument` — for
example `WithOperation` together with `WithOplog`, or `WithOplog` together with either write hook.

### 8.1 Construction (`Open`, `NewSwapSafe`)

| Option | What it enables | Where it is used |
|---|---|---|
| `WithReadReplicas(...gorm.Dialector)` | Registers GORM DBResolver so `SELECT`s round-robin across replicas while transactions stay on the primary | Read offloading in multi-replica deployments |
| `WithMaxOpenConns(n)` | Caps total pooled connections, bounding DB-side resource use and back-pressuring the app instead of the database | Always set explicitly in production |
| `WithMaxIdleConns(n)` | Caps retained idle connections, trading reconnect cost against idle resource use | Production tuning |
| `WithConnMaxLifetime(d)` | Forces periodic connection recycling, so the pool picks up a failover, DNS change, or credential rotation instead of pinning to a dead primary | Always set in production |
| `WithCircuitBreaker(cb)` | Fail-fast on a degraded database instead of pile-on; `Ping` and every operation consult it | Production services; omit in tests |
| `WithSlowQueryThreshold(d)` | Warn-level `"slow query"` logging above `d` (default 200 ms) | Contention and gray-failure diagnosis |
| `WithDebug()` | Verbose per-statement logging | Local development and targeted incident debugging — never a default |
| `WithQueryTimeout(d)` | A default per-statement deadline (`statement_timeout`), bounding held locks and gray-failure blast radius | Always set; overridable per call |
| `WithOplogWrapper(w)` | Supplies the `AEADWrapper` (§7.10). **Required** for any oplog write; without it `WithOplog`/`Append` fail rather than writing plaintext | Set once at startup from the crypto subsystem |
| `WithHasher(h)` | Supplies the `Hasher` (§7.10) used for the chain. **Required** for any oplog write or chain verification; the layer names no hash algorithm of its own | Set once at startup from the crypto subsystem |
| `WithOplogKeyName(keyName)` | Names the wrapping key used for oplog payloads (DB-level default) | Set once at startup from deployment config |
| `WithLogger(logger)` | Bridges the GORM's logs into the given `slog.Logger` | Set once at startup from deployment config |

### 8.2 Result shaping (reads, and `Update`/`Delete` predicates)

| Option | What it enables | Where it is used |
|---|---|---|
| `WithWhereClause(where, args...)` | An additional parameterized predicate; the layer owns parameterization, the caller owns meaning | Reads; and `Update`/`Delete` for arbitrary guards beyond a version CAS |
| `WithLimit(n)` | Bounded result sets | Outbox/oplog relay batches, reconciler sweeps, paginated list APIs |
| `WithOrder(order)` | Deterministic ordering | Anything paged; FIFO draining (`create_time asc`); oplog reads (`version asc`) |
| `WithTableName(name)` | Targets an alternate table for one call | Shards, partitions, migration shadow tables; how the oplog reaches a shard for `oplog_entries` |

### 8.3 Write shaping

| Option | What it enables | Where it is used |
|---|---|---|
| `WithFieldMasks(cols...)` | Writes exactly the named columns — defeats GORM's zero-value ambiguity (a `false`/`0`/`""` silently not written) and full-row clobbering. Also recorded in the oplog operation, without which replaying an `UPDATE` is wrong | Every partial update. Maps directly onto protobuf `FieldMask` semantics |
| `WithNullPaths(cols...)` | Explicitly sets columns to `NULL` — the other half of correct partial updates | Clearing optional fields. **Must be disjoint from `WithFieldMasks`**; overlap is `ErrInvalidArgument` |
| `WithVersion(&v, WithVersionColumn(name))` | Compare-and-swap on a version column with increment on success; zero rows ⇒ `ErrStaleVersion`, unconditionally — including when the row does not exist, since the code is determined by whether the guard was requested, not by why the statement affected no rows. Prevents lost updates (#2) and makes read-modify-write safe. Column name is a parameter (default `version`), so no base type is imposed on the model | `Update` and `Delete`, on every read-modify-write or removal of a contended aggregate; a repository should make it mandatory rather than leaving it to callers |
| `WithOnConflict(target, action)` | `ON CONFLICT <target> DO NOTHING` or `DO UPDATE SET <cols>` ⇒ **idempotent insert** | Idempotency-key reservation, oplog/outbox dedup, creates on a natural unique key, migration seeding. Answers ambiguous commit (#3) and duplicate processing (#4) |
| `WithLockForUpdate(mode)` | `FOR UPDATE`, `FOR UPDATE SKIP LOCKED`, `FOR UPDATE NOWAIT` | High-contention rows where optimistic retries thrash; `SKIP LOCKED` for work-queue claiming without workers queueing behind one another. When to prefer pessimistic locking is the application's contention decision |
| `WithReturnRowsAffected(*int64)` | Exposes the rows-affected count to the caller | Required to *use* `WithVersion` and `WithOnConflict` correctly — it is how "stale CAS" and "conflict no-op" are observed |
| `WithSkipDefaultTransaction()` | Skip the default transaction created by GORM around the write statement | For performance-sensitive single query statements |

### 8.4 Write-safety hooks

| Option | What it enables | Where it is used |
|---|---|---|
| `WithBeforeWrite(fn func(ctx, Reader, Writer, any) error)` | A pre-write check or effect **inside the write's transaction**; a non-nil return aborts the write. Rejected with `ErrInvalidArgument` on a transaction-scoped handle (§5). Cannot be combined with `WithOplog` | Normalization, cross-row preconditions that must not be bypassable at a call site |
| `WithAfterWrite(fn func(ctx, Reader, Writer, any) error)` | A post-write effect **in the same transaction**, rolled back atomically on error — database effects only, never the hook's effects outside it; runs after `WithOperation` has filled its descriptor, so the hook may act on it. Rejected with `ErrInvalidArgument` on a transaction-scoped handle (§5). Cannot be combined with `WithOplog` | Transactional outbox enqueue, audit rows, derived-state updates. The layer guarantees atomicity; it does not know what the hook does |
| `WithHooksRetries(backoff, limit)` | Retry policy for the transaction the layer opens for the hooks. Default: **no retry** (`limit = 0`). Each attempt re-runs the hooks, so a non-zero limit is a claim that they are idempotent outside the database as well as inside it. No effect without a hook | Hooked writes on a contended row, where a lost compare-and-swap or a serialization failure is worth one more attempt |
| `WithVetForWrite(fn func(ctx, core.WriteOp, any) error)` | Caller-supplied validation at the write choke point, additional to the model's own `core.VetForWriter` | Rules that do not belong on the model: request-scoped, cross-aggregate, or policy-derived |
| `WithSkipVetForWrite()` | A controlled, auditable bypass of both validation paths | Trusted system and migration writes only — never a default, and every use is reviewable |

The model-implemented `core.VetForWriter` remains the unbypassable baseline; `WithVetForWrite` is
additive, not a replacement.

### 8.5 Transaction control (`DoTx`)

| Option | What it enables | Where it is used |
|---|---|---|
| `WithRetryLimit(n)` | Bounds attempts; exhaustion ⇒ `ErrUnavailable` wrapping the cause (default 3) | Tune per call site by expected contention |
| `WithBackoff(b)` | Selects the delay curve; `ExpBackoff` adds full jitter | `ExpBackoff` for anything concurrent — jitter is what breaks retry storms (#11) |
| `WithRetryable(func(error) bool)` | **Caller-supplied** retry classifier, replacing the default | When a domain-specific error should be retried by the loop, or when a default-retryable error must not be |
| `WithTxIsolation(level)` | `READ COMMITTED` (default), `SERIALIZABLE` for multi-row invariants, `READ ONLY DEFERRABLE` for conflict-free reports. Applied before the first statement | Chosen per operation by the application; the layer only applies it |
| `WithReadOnly()` | Marks the transaction read-only: rejects accidental writes and signals replica routing | Reports, list endpoints, verification passes |
| `WithNestedTransaction()` | Makes `DoTx` **always open a transaction**. Inside one the caller already opened, that is a *nested* transaction in GORM's sense — a `SAVEPOINT` before the handler, rolled back to on failure — so an inner error is recoverable and leaves the outer transaction alive. Without it, `DoTx` **joins** the outer transaction: the handler runs on the existing transaction, issues no `BEGIN`/`COMMIT`, runs no retry loop, and an inner error propagates to fail the whole unit of work. Outside a transaction the option has no effect, since `DoTx` opens one either way | Repository or sub-operation calls whose failure the caller wants to absorb (an optional enrichment, a best-effort side write) rather than lose the transaction over |

### 8.6 Routing and consistency

| Option | What it enables | Where it is used |
|---|---|---|
| `WithPrimary()` | Forces a read to the primary, bypassing replica routing | Any read that feeds a versioned write — a CAS guard computed from a lagging replica produces spurious conflicts or a lost update; also cache-bypassing reads |
| `WithLSNWait(lsn, timeout)` | Waits (bounded) for a replica to replay past a captured LSN, falling back to the primary on timeout | Read-your-writes after a commit (#13). The layer provides the wait; how long to wait and when to pin is the application's policy |

### 8.7 Oplog / audit

| Option | What it enables | Where it is used |
|---|---|---|
| `WithDomain(domain)` | Selects the shard: the entry/metadata/ticket tables, the `version` ordering scope, and the hash chain (default `global`) | Every oplog call. One domain per package or per group of resources that must be mutually ordered |
| `WithOperation(*oplog.Operation)` | Fills a caller-owned operation descriptor (op type, resolved table name, encoded value, field masks) instead of writing an entry, so several mutations can be emitted as **one entry per transaction**. Filled before `WithAfterWrite` runs, so the hook may act on it | Multi-mutation transactions — the recommended default. Mutually exclusive with `WithOplog` |
| `WithOplog()` | Acquires a ticket, builds a one-operation entry, appends and redeems, all in the write's transaction | Genuinely single-mutation transactions only. Mutually exclusive with `WithOperation`, `WithBeforeWrite` and `WithAfterWrite` — it is itself a fixed pair of hooks performing the audit write |
| `WithOplogMetadata(map[string]string)` | Attaches queryable key/value context (actor, request id, scope) to the entry; included in the chain hash, so it is as tamper-evident as the payload | `Oplog.Append`, and per-write when using `WithOplog` |
| `WithOplogKeyName(keyName)` | Per-operation override of the wrapping key | Key-rotation windows |
| `WithTicket(*Ticket)` | Supplies an already-acquired reservation to a write that would otherwise fetch its own | Composing several writes and one entry under one reservation; passing a reservation across repository boundaries |

`WithOplogWrapper` is construction-only (§8.1): the wrapper is deployment infrastructure, and
requiring it per call would leak it into every repository.

### 8.8 Schema

| Option | What it enables | Where it is used |
|---|---|---|
| `WithMigrationLock(key)` | Advisory-lock single-runner for migrations and seeding, so N replicas apply them exactly once (#14) | Always, whenever more than one replica can start concurrently |
| `WithPreMigrationHook(fn)` | Validates assumptions, or repairs a known bad state, before a migration runs | Risky or data-shape-dependent migrations |

---

## 9. Out of scope

Reaffirmed. The layer stops at the primitive; the application composes the behaviour.

| Application-level concern | What the layer provides instead |
|---|---|
| Reconcilers / level-triggered recovery loops | `FindWhere` + `WithLimit`/`WithOrder` + `WithVersion` transitions |
| Durable state machines | a version column, field-mask updates, `ErrStaleVersion` |
| Outbox **relay**, publishers, consumers | in-tx oplog/outbox **write** + after-hooks |
| Saga orchestration and compensation | atomic transactions + typed errors |
| Retry **policy** (counts, which errors, breaker thresholds) | the `DoTx` loop + jittered backoff + `WithRetryable` + typed errors |
| Business **validation rules** | `core.VetForWriter` + `WithVetForWrite` |
| Idempotency-**key** design and storage | `WithOnConflict` + `ErrConflict` |
| Leader election, fencing tokens, leases | advisory locks + `WithVersion` |
| Isolation-level **choice** per operation | `WithTxIsolation` to set it |
| Breakers on non-DB dependencies | none — the built-in breaker guards the DB edge only |
| Oplog delivery, replay application, retention | `Oplog.Read` + `VerifyChain` |
| Tamper-evidence beyond the chain (proofs, anchoring, signatures) | the per-domain hash chain + AEAD (§7) |
| Durability knobs (`synchronous_commit`, standby counts, `idle_in_transaction_session_timeout`) | deployment configuration, not layer code |

---

## 10. Future considerations

Deliberately excluded from this specification, recorded with their motivation so the exclusion is
a decision rather than an omission.

**Tracing hooks (`WithTracer`).** Distributed tracing would place a span around every statement,
carrying SQL fingerprint, rows affected, retry attempt and domain — the only practical way to
attribute a slow request to a specific query, to see a `DoTx` retry storm as it happens, or to
correlate a lock wait with the upstream request that caused it. It is excluded now because it
requires committing to a tracing library and a span-attribute convention across the whole server,
which is a project-wide decision this layer should not make unilaterally, and because the slog
bridge with `WithSlowQueryThreshold` and `WithDebug` covers the diagnostic need until then. The
`Option` shape (`WithTracer(t Tracer)` with a layer-owned minimal `Tracer` interface, mirroring
`CircuitBreaker`) is the intended landing spot; nothing in this specification blocks it.

**Oplog structure evaluation.** The entry shape in §7 is a Boundary-derived starting point. It
should be evaluated against how mature cloud-native systems structure audit and change logs
(record granularity, schema evolution of payloads, indexing and query surface for auditors,
retention and compaction, delivery semantics) before it is treated as settled. Explicitly not
part of this work.

**Merkle log and proofs.** A chain gives full sequence tamper-evidence but O(n) proofs: a
verifier must possess and replay the whole range. A Merkle log (RFC 6962-style) gives O(log n)
inclusion and consistency proofs, selective disclosure, and random-access third-party
verification. The intended composition is not either/or — keep the chain *inside* the Merkle leaf,
so the in-leaf `prev_hash` remains a cheap local order witness while the tree serves remote
auditors. Deferred because the implementation surface (leaf/node domain separation, split rule,
peak-stack persistence) is easy to get subtly wrong and is not needed while every verifier is
local.

**External anchoring and witness cosigning.** This is the property that actually stops a
compromised host from rewriting history, and the chain does not provide it: an adversary who can
write both the entries and the ticket row can produce a self-consistent alternate log. Anchoring
signed heads to independent WORM storage with witness cosigning, on a hybrid trigger (every *T*,
or every *N* entries, plus shutdown), bounds the tamper-exposure window to the anchoring cadence
plus propagation latency. Its cost is multi-party round-trip latency, and it presupposes the
signature and key-management decisions below.

**Signatures and non-repudiation.** The chain and AEAD give integrity and confidentiality against
anyone without the keys, but a symmetric construction proves nothing to a third party who holds
the same key. Non-repudiation requires signing — checkpoints rather than entries — with a
long-horizon, crypto-agile scheme (hash-based signatures are the natural fit for a
decade-plus retention horizon). Needed only once an external auditor must verify without
trusting the operator.

**Forward-secure key evolution.** If host compromise is in the threat model, any resident key can
forge future entries regardless of the construction. Per-epoch key ratcheting with erasure limits
what a compromise can rewrite. Requires the anchoring cadence to be settled first, since the epoch
boundary and the anchor boundary should coincide.

**Cross-domain ordering.** Domains are independently ordered by design (§7.2), and nothing here
provides a global order across them. If a use case ever needs one, the options are a coarser
domain (accepting the contention) or a separate causality mechanism above the layer; neither
should be retrofitted into the ticket.

---

## 11. Implementation order

Each phase is independently shippable and independently testable. Phase 1 is the correctness
floor: the primitives every pattern in `distributed-failure-modes.md` is built on.

| Phase | Content | Why first |
|---|---|---|
| **0 — Foundation** | `Reader`/`Writer`/`ReadWriter`, `DB`, `Open`, pool config, `Escape`, generics, slog logger, error translation and the full typed vocabulary of §4, `wrapError`, default retry classifier | Nothing else is testable until the seam executes and errors carry meaning |
| **1 — Correctness primitives** | `WithVersion` + `WithReturnRowsAffected` + `ErrStaleVersion` (distinct from `ErrRecordNotFound`), `WithOnConflict`, `WithFieldMasks`/`WithNullPaths`, `DoTx` with `WithRetryLimit`/`WithBackoff`/`WithRetryable` | Optimistic locking and idempotent writes are the base of every robustness pattern above the layer |
| **2 — Transaction integrity** | `IsTx`, join-vs-`WithNestedTransaction` semantics, `WithTxIsolation`, `WithReadOnly`, `Now(ctx)`, hook signature with tx-scoped `Reader`/`Writer`, hook transaction contract with `WithHooksRetries` | Makes the orchestrator/repository layering realizable and in-tx side effects possible |
| **3a — Audit structure** | Leaf `internal/oplog`: `Operation`/`Operations` encoding, `Entry`, `Genesis`/`ComputeHash`/`MetadataHash`, AEAD `Encrypt`/`Decrypt` with AAD binding, `VerifyChain` | Database-free, so it lands and is fully tested (including adversarial chain vectors) independently of everything else |
| **3b — Audit persistence** | In `internal/dbv2`: entry/metadata schema per domain, `Ticketer`, `Oplog.Append`/`Read`/`VerifyChain`/`Head`, `WithDomain`/`WithOperation`/`WithOplog`/`WithOplogMetadata`/`WithTicket`/`WithOplogKeyName` | Depends on 3a and on phases 1–2 (CAS + rows-affected for ticket redemption, tx-scoped writes, transaction time) |
| **4 — Schema and bootstrap** | `Migrator` with advisory-lock single-runner, dirty-state reporting, `WithPreMigrationHook`, per-domain oplog table creation and idempotent ticket seeding | Ticket seeding depends on `WithOnConflict` and the advisory lock; runtime ticketing depends on seeding |
| **5 — Operational** | `SwapSafeDB`/`Swap`, `CircuitBreaker` wiring, `WithQueryTimeout`, advisory-lock API, replica routing with `WithPrimary`/`WithLSNWait` | Multi-replica and multi-node safety, on top of a correct core |
| **6 — Ergonomics** | `LookupWhere`, `Query`, `Exec`, `ScanRows`, `WithLimit`/`WithOrder`, `WithLockForUpdate` | Removes the remaining pressure to reach for `Escape` |

Three cross-cutting acceptance conditions:

1. No `Reader`/`Writer` signature exposes `*gorm.DB` — only `Escape` does.
2. A `gomock`-generated `ReadWriter` must be sufficient to unit-test any repository. If a
   repository needs to type-assert to a concrete type, the interface is wrong.
3. `internal/oplog` imports nothing from `internal/dbv2`, and no `gorm.io/*` package. Enforce it
   in CI (an import-boundary lint or a `go list -deps` assertion), because this is the constraint
   that keeps §2.1 true and it is silently easy to violate with one convenience import.

---

## Dev notes

### 1. Transaction timestamp

One design objective is that every record/row created or updated during a transaction must have the same `create_time`/`update_time` timestamps, that is defined by the time at the beginning of the transaction. When running inside a transaction in Postgres, the expression `CURRENT_TIMESTAMP` returns the timestamp at the beginning of the transaction (see `Test_TX_Default_UpdateTime_Postgres` in `dbv2/db_test.go`). However, this is not the case with SQLite, where the timestamp returned is always the result of the `NowFunc` function defined in the GORM config  (see `Test_TX_Default_UpdateTime` in `dbv2/db_test.go`).

The use of `default:current_timestamp` in GORM tags is not enough, even with Postgres. If multiple records are created within the same TX, they will not have the same associated timestamp. **Thus, `create_time` and `update_time` timestamps must be handled by the application logic**. To enforce this, we follow the following rule: `create_time` and `update_time` fields are required to be `NOT NULL` with **no default value**. 

The DB layer provided in the `dbv2` package must handle `create_time` and `update_time` transparently. For any schema having a `create_time` (resp. `update_time`) field, it will be set by the layer upon creation (resp. update). Records created/updated in the same transaction must have the same timetamps. 

**Implementation**

`DoTx` spawns a transaction and scopes it to a new `DB` handle over the same connection, which
lives only for the duration of that transaction. That handle carries the two values that are
properties of the transaction rather than of the connection:

```go
type txConfig struct {
    txStartTime time.Time
    readOnly    bool
}
```

The handle holds it as a **pointer**, and its presence *is* the answer to `IsTx()`: nil outside a
transaction, non-nil inside one. That is deliberate — a separate boolean could disagree with the
configuration beside it, leaving a handle that reports a transaction but has no start time to
give `Now(ctx)`. With a pointer that state is not expressible.

`Writer.Now(ctx)` resolves to `txStartTime` inside a transaction and to the current statement time
outside one, and the read-only guard consults `readOnly`. Neither value is an option: an option is
something a caller may omit and the layer may default, whereas a transaction always has a start
time and always is or is not read-only. Both are therefore required fields, set once, by the only
code that may set them — the transaction plumbing, on the handle it hands the handler.

Only that path constructs a transaction-scoped handle, so "am I in a transaction" is a property of
the value a method received rather than something inferred from the connection underneath it.
Inferring it from the connection pool answers a different question whenever handle and connection
were not built together, which is how a handle can end up believing it is outside a transaction
while executing inside one.

The start time is computed once, immediately after the transaction begins, on the transaction's
own handle:
- SQLite as underlying driver: `NowFunc()`, since SQLite has no transaction-start clock —
  `CURRENT_TIMESTAMP` there is the statement time.
- Postgres as underlying driver: `SELECT CURRENT_TIMESTAMP`, which inside a transaction returns
  the transaction's start time (note: another option is `UPDATE users SET create_time =
  CURRENT_TIMESTAMP`). Asking a different pooled connection would return neither, which is why the
  statement runs on the transaction's handle.

**NB**: Benchmarking may determine whether a single SQL statement `SELECT CURRENT_TIMESTAMP` is faster than per-query reference to `CURRENT_TIMESTAMP`

### 2. Two timestamp representations

`oplog_entries` stores `create_time_ns`/`update_time_ns` as `bigint` Unix nanoseconds; every other
table stores `timestamptz` via `caas.timestamp.v1.Timestamp`. The rule: **a timestamp that is hashed
is stored as an integer; a timestamp that is merely recorded is stored as a timestamp** (§7.4).

Two consequences to expect, neither of them a bug:

- **Same instant, different rendering.** Rows written in one transaction take the same
  `Writer.Now(ctx)` value, but on Postgres the ordinary tables truncate it to microseconds while the
  entry keeps full nanoseconds. Comparing the two by hand shows differing digits below the
  microsecond.
- **SQLite hides precision bugs.** SQLite round-trips full nanoseconds; Postgres `timestamptz`
  keeps microseconds and MySQL `DATETIME` seconds. Anything that reintroduces a timestamp column
  for a hashed value passes the SQLite suite and fails only in production, which is why the
  entry round-trip test is `[PG]` (testcases §17.5).

---

## Appendix

### A.1. Explicitly not reviewed

`tx.go`

- `ExpBackoff` logic generation trusted. One should review that it matches the exponential backoff and jitter mentionned (https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)



