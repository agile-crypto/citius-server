# Inventory of the `internal/db` Layer — v1

A complete inventory of the interfaces, types, functions and options that exist today in
`internal/db`, with the role of each element and, for every option, a statement of **what it
enables**.

This document describes the package **as it is**, not as it should be. Comparison against
[`gorm-layer-spec.md`](./gorm-layer-spec.md) is the subject of
[`gaps_analysis.md`](./gaps_analysis.md).

---

## 0. Status of the package

| Fact | Value |
|---|---|
| Package | `github.com/agile-crypto/citius-server/internal/db` |
| Compiles | Yes (`go build ./internal/db` succeeds) |
| Bodies implemented | Option constructors, `getOpts`/`getDefaultOptions`, `ConstBackoff.Next`, `NewOplogEntry`, `OplogEntry.TableName`, `newGORMLogger`, all type/interface declarations |
| Bodies stubbed | **47** `panic("not implemented")` sites |
| Test suites written | `db_test.go`, `swap_safe_db_test.go` (marked IMPLEMENTED in `TESTCASES.md`); 8 further suites planned but unwritten |

Stub distribution:

| File | Stubs | File | Stubs |
|---|---|---|---|
| `db.go` | 14 | `logger.go` | 5 |
| `swap_safe_db.go` | 10 | `migrate.go` | 4 |
| `generics.go` | 6 | `oplog.go` | 4 |
| `errors.go` | 3 | `tx.go` | 1 |

**Reading:** `internal/db` v1 is a *specification by signature* — the contract (interfaces,
options, doc comments, execution orders, error mappings) is fully expressed and a behavioural
test suite exists against it; the executable bodies are largely pending. Every capability
listed below is therefore "declared" unless noted otherwise.

The package's declared import policy (`doc.go`): may import `internal/core`, `internal/errors`,
stdlib, `gorm.io/*`, `gormigrate`; must **not** import any domain package.

---

## 1. Interfaces

### 1.1 `Reader` (`interfaces.go`)

**Role.** The read-side seam. Repositories depend on `Reader`, never on `*gorm.DB`. It is the
mockable boundary that decouples the application from GORM and from the driver.

| Method | Signature | Role | Applicable options |
|---|---|---|---|
| `LookupByID` | `(ctx, dest any, id string, opt ...Option) error` | Populate `dest` (pointer to a GORM model) by primary key. Returns `CodeNotFound` when no row matches. | `WithTableName`, `WithWhereClause` |
| `SearchWhere` | `(ctx, dest any, where string, args []any, opt ...Option) error` | Populate `dest` (pointer to a slice) with all rows matching `where`/`args`. An empty result is **not** an error. | `WithTableName`, `WithWhereClause` |

Design note: `any` in the method signatures is deliberate (Go forbids generic interface
methods); compile-time type safety is restored by the generic wrappers of §4.

### 1.2 `Writer` (`interfaces.go`)

**Role.** The write-side seam, and the single choke point through which every mutation flows.
It owns the write lifecycle (hooks → validation → SQL → hooks → oplog) and the transaction
boundary.

| Method | Signature | Role |
|---|---|---|
| `Create` | `(ctx, value any, opt ...Option) error` | INSERT `value`. Returns `CodeAlreadyExists` on unique-constraint violation. |
| `Update` | `(ctx, value any, opt ...Option) error` | UPDATE `value`. Returns `CodeNotFound` when zero rows match (including when the caller's `WithWhereClause` excludes them — this is how a stale optimistic-lock write surfaces). |
| `Delete` | `(ctx, value any, opt ...Option) error` | DELETE by primary key. Returns `CodeNotFound` when no row matches. |
| `DeleteWhere` | `(ctx, model any, where string, args []any, opt ...Option) error` | Bulk DELETE matching `where`/`args`; `model` supplies table resolution. **Does not** run hooks or `VetForWrite`. Zero rows deleted is not an error. |
| `DoTx` | `(ctx, handler TxHandler, opt ...Option) error` | Run `handler` inside a retryable transaction. |

**Canonical write execution order** (`Create`, per `IMPLEMENTATION_PLAN.md` and the doc
comments; `Update`/`Delete` are identical with `core.OpUpdate` / `core.OpDelete`):

1. `CircuitBreaker.Execute` — if configured; returns `CodeUnavailable` when open.
2. `withBeforeWrite(value)` — abort on non-nil error.
3. Unless `withSkipVetForWrite`: if `value` implements `core.VetForWriter`, call
   `VetForWrite(ctx, core.OpCreate)`; failure ⇒ `CodeInvalidArgument`.
4. The SQL statement (via GORM).
5. `withAfterWrite(value)` — abort/report on non-nil error.
6. If `withOplog`: write the signed `OplogEntry` (same `*gorm.DB` handle ⇒ same transaction
   when inside `DoTx`).

Per-method option applicability:

| Option | Create | Update | Delete | DeleteWhere |
|---|:---:|:---:|:---:|:---:|
| `WithBeforeWrite` / `WithAfterWrite` | ✓ | ✓ | ✓ | ✗ (documented as ignored) |
| `WithSkipVetForWrite` | ✓ | ✓ | ✓ | ✗ |
| `WithColumns` | — | ✓ | — | — |
| `WithWhereClause` | — | ✓ | — | (primary `where` is a parameter) |
| `WithOperation` | ✓ | ✓ | ✓ | ✓ |
| `WithOplog` | ✓ | ✓ | ✓ | ✓ |
| `WithDomain` | ✓ | ✓ | ✓ | ✓ |
| `WithOplogKeyID` (override) | ✓ | ✓ | ✓ | ✓ |
| `WithTableName` | ✓ | ✓ | ✓ | ✓ |

`WithOperation` and `WithOplog` are **mutually exclusive** — passing both is an error
(`TestCreate_WithOperationAndOplogFails` and siblings).

### 1.3 `ReadWriter` (`interfaces.go`)

**Role.** `Reader` + `Writer`. The interface a repository that both reads and writes should
depend on. Satisfied by `*DB` and `*SwapSafeDB` (compile-time assertions in both files).

### 1.4 `TxHandler` (`interfaces.go`)

```go
type TxHandler func(ctx context.Context, r Reader, w Writer) error
```

**Role.** The unit of work executed by `DoTx`. `r` and `w` are both backed by the
transaction-scoped `*gorm.DB` and must not escape the handler. A non-nil return rolls back;
`nil` commits. Reader and Writer are passed separately so the handler body makes explicit which
statements are reads and which are writes.

### 1.5 `Backoff` (`tx.go`)

**Role.** The retry-delay strategy consumed by `DoTx` — the *mechanism* half of retry, with the
timing curve supplied by the caller.

| Element | Role |
|---|---|
| `Backoff.Next(attempt int) time.Duration` | Delay before retry number `attempt` (zero-indexed). |
| `ConstBackoff{Wait}` | Fixed delay. **Implemented.** The package default (`20ms`). |
| `ExpBackoff{Base, Cap}` | Truncated exponential backoff with full jitter: `ceiling = min(Cap, Base << attempt)`, `delay = rand[0, ceiling)`. Defaults `Base=20ms`, `Cap=1s`. Enables anti-thundering-herd retry. *Stubbed.* |

### 1.6 `CircuitBreaker` (`circuit_breaker.go`)

**Role.** Fail-fast guard around every DB operation, so a degraded or dead database sheds load
instead of accumulating blocked callers.

| Element | Role |
|---|---|
| `Execute(ctx, fn func() error) error` | Run `fn` under the breaker. When open, returns `CodeUnavailable` **without** calling `fn`. Records success/failure. |
| `State() CircuitState` | Observability accessor. |
| `CircuitClosed` / `CircuitHalfOpen` / `CircuitOpen` | The three observable states. |

The interface is intentionally minimal so in-process (`sony/gobreaker`) and distributed
implementations can both satisfy it. Installed via `WithCircuitBreaker` at construction; applies
to `Ping` and every read/write operation.

---

## 2. Concrete types

### 2.1 `DB` (`db.go`)

**Role.** The plain GORM wrapper and the default `ReadWriter` implementation. No mutex, no
`Swap` — use it in tests and single-node services where hot connection replacement is not needed.

```go
type DB struct {
    underlying *gorm.DB  // package-private handle
    opts       options   // resolved at construction, immutable thereafter
}
```

| Function / method | Role |
|---|---|
| `New(ctx, dialector, opt...) (*DB, error)` | Open the connection, apply options, configure the pool, register DBResolver when replicas are given, install the slog-backed GORM logger, and verify connectivity with `Ping`. Driver-agnostic: takes a `gorm.Dialector`, so drivers are chosen at the binary layer. |
| `(*DB).new(ctx, gormDB, opt...)` | Unexported constructor from an existing `*gorm.DB` (used for tx-scoped copies and tests). |
| `Escape(fn func(*gorm.DB, ...Option) error, opt...) error` | The documented escape hatch: hands the raw `*gorm.DB` to `fn` for features `Reader`/`Writer` do not expose (Joins, Preload, raw SQL). Explicitly **not** for the service layer. Keeping `*gorm.DB` out of the interfaces is what keeps mocks cheap (design decision D7). |
| `Ping(ctx) error` | Liveness check. Short-circuits to `CodeUnavailable` when the breaker is open. |
| `Migrator() *Migrator` | Accessor for the schema subsystem bound to this connection. |
| `Close() error` | Close the underlying `sql.DB`. |
| `runInTx(ctx, handler, opts) error` | Unexported: `Begin` → build a `*DB` copy over the tx handle → `handler(ctx, txDB, txDB)` → `Commit`/`Rollback`. The copy is what makes writes inside the handler (including the oplog insert) part of the same transaction. |

### 2.2 `SwapSafeDB` (`swap_safe_db.go`)

**Role.** Zero-downtime connection replacement. Embeds `*DB` and adds a `sync.RWMutex`; every
`Reader`/`Writer` method and `Escape` re-declares itself only to take `mu.RLock()` before
delegating. `Swap` takes the exclusive lock.

```go
type SwapSafeDB struct {
    mu sync.RWMutex
    *DB
}
```

| Method | Role |
|---|---|
| `NewSwapSafe(db *DB) *SwapSafeDB` | Wrap an existing `*DB`. |
| `Swap(ctx, newDB *gorm.DB) error` | Acquire the write lock (drains in-flight operations), replace `DB.underlying`, release, then close the old handle. `CodeInvalidArgument` if `newDB` is nil. Use cases: credential rotation, replica promotion, failover. |
| `Escape` + all 7 `Reader`/`Writer` methods | Read-locked delegations to the embedded `*DB`. |

The split (rather than a mutex on `DB`) means callers who do not need hot-swap pay no locking
cost (design decision D6). Both types satisfy `ReadWriter`, so this is a deployment-time choice
invisible to repositories.

### 2.3 `Migration` / `Migrator` (`migrate.go`)

**Role.** The schema-evolution companion, co-located in the package so it can reach
`*gorm.DB` directly (design decision D5). Backed by `gormigrate`.

| Element | Role |
|---|---|
| `Migration{ID, Migrate, Rollback}` | One versioned migration. `ID` must be unique and lexicographically sortable (`20260101120000_create_keys_table`). `Rollback` may be nil ⇒ irreversible. |
| `Migrator.Register(migrations ...Migration) *Migrator` | Accumulate migrations; chainable; may be called repeatedly. |
| `Migrator.Migrate(ctx) error` | Apply all pending migrations in ascending `ID` order. Applied IDs tracked in a `migrations` table ⇒ **idempotent**. |
| `Migrator.RollbackLast(ctx) error` | Revert the most recent migration. |
| `Migrator.RollbackTo(ctx, migrationID) error` | Revert everything applied at or after `migrationID`, in reverse order. |

Migration *definitions* are intended to live in a sibling package (`internal/db/migrations/`),
keeping SQL out of `internal/db`. That package does not exist yet.

### 2.4 `OplogEntry` (`oplog.go`)

**Role.** The in-transaction audit / change-data-capture record. It is the mechanism behind
"one oplog entry per transaction, ordered within a domain", per `README.md`.

```go
type OplogEntry struct{ *store.OplogEntry }   // proto-backed, GORM-tagged
```

Persisted shape (from `proto/server/store/oplog.proto`): `id`, `create_time`, `update_time`,
`version`, `domain`, `mac_key_id`, `operations` (protobuf-encoded `Operations`), `mac`,
`mac_algorithm`, `metadata` (child rows, cascade delete). A unique index on
`(version, domain)` enforces ordering uniqueness inside a domain.

| Element | Role |
|---|---|
| `NewOplogEntry(ctx, version, operations, metadata, opts...)` | Build a sealed entry: marshals `[]*pbs.Operation` into `operations`, converts the metadata map to `[]*store.Metadata`, applies `WithDomain`. Operations cannot be changed afterwards. The MAC is **not** computed here — the caller must call `computeMAC` before writing. **Implemented.** |
| `TableName()` | Fixes the base table to `oplog_entries`. **Implemented.** |
| `computeMAC(ctx, keyID, macFn)` | Compute and store `mac`, `mac_algorithm`, `mac_key_id`. The MAC covers `(Version, Domain, Operations, MacKeyID, Metadata)`. |
| `verifyMAC(ctx, verifyFn)` | Constant-time verification. `nil` when authentic; `CodeDataLoss` on mismatch (tamper detection); `CodeInvalidArgument` when the MAC is empty. |
| `writeToDB(ctx, w Writer, opts...)` | Insert via a `Writer` — so it lands in the caller's transaction. Table name is `<base>_<domain>` (e.g. `oplog_entries_global`); `WithTableName` overrides the base but the domain suffix is always applied ⇒ **domain sharding**. |
| `writeOplogEntry(ctx, w, entry, opts...)` | Unexported helper used by the write path. |

`Operation` / `OpType` / `Operations` are proto types (`gen/go/server/store`), not defined by
this package: `Operation = (op_type, type_name, value)` where `value` is the protobuf-encoded
resource and `type_name` is the DB table name (asserted by
`TestCreate_WithOperation_FillsOperationCorrectly`).

### 2.5 `gormLogger` (`logger.go`)

**Role.** Bridge GORM's logging interface to `log/slog`, giving structured, context-carrying
persistence observability.

| Element | Role |
|---|---|
| `newGORMLogger(slowThreshold)` | Construct the bridge at level `Warn`. **Implemented.** |
| `LogMode`, `Info`, `Warn`, `Error` | Standard `gormlogger.Interface` surface. |
| `Trace(ctx, begin, fc, err)` | Post-statement hook. `elapsed > slowThreshold` ⇒ `slog.WarnContext("slow query", …)`; `err != nil` ⇒ `slog.ErrorContext("query error", …)`; otherwise `slog.DebugContext("query", …)`. |

### 2.6 Error translation (`errors.go`)

**Role.** Convert driver and GORM errors into the project's stable `internal/errors` vocabulary
so callers branch on **meaning**, never on driver strings.

| Function | Role |
|---|---|
| `wrapError(ctx, op, err) error` | Called by every `Reader`/`Writer` method before returning. |
| `isRetryable(err) bool` | The `DoTx` retry classifier. True for Postgres `40001` (serialization failure), `40P01` (deadlock), SQLite `BUSY` (5) / `LOCKED` (6). |
| `classifyDriverError(err) errors.Code` | Map driver errors that GORM does not surface as sentinels. |

Declared mapping:

| Condition | Code |
|---|---|
| `gorm.ErrRecordNotFound` | `CodeNotFound` |
| `gorm.ErrDuplicatedKey` | `CodeAlreadyExists` |
| `gorm.ErrForeignKeyViolated` | `CodeFailedPrecondition` |
| `gorm.ErrInvalidData`, `ErrPrimaryKeyRequired`, `ErrModelValueRequired` | `CodeInvalidArgument` |
| Postgres `40001` / `40P01`, SQLite BUSY/LOCKED | `CodeUnavailable` (**and** retryable) |
| Postgres `57P01`, connection refused, I/O error | `CodeUnavailable` |
| Disk-full / corruption indicators | `CodeDataLoss` |
| Already an `*errors.Error` | preserve code, extend the `Op` chain |
| Anything else | `CodeInternal` |

No new codes were needed in `internal/errors`.

---

## 3. Transaction mechanics — `DoTx`

**Role.** Atomicity plus bounded retry of transient failures, with the loop owned by the layer
and the policy supplied by the caller.

Declared loop:

```
for attempt := 0; ; attempt++ {
    err := db.runInTx(ctx, handler, opts)
    if err == nil                  { return nil }
    if !isRetryable(err)           { return wrap(err) }
    if attempt >= withRetryLimit   { return wrap(err, CodeUnavailable) }
    select {
    case <-ctx.Done():             return CodeUnavailable "context cancelled during retry"
    case <-time.After(withBackoff.Next(attempt)):
    }
}
```

Properties this provides: atomic multi-write units of work; automatic retry of serialization
failures and deadlocks; caller-tunable attempt count and delay curve; cancellation respected
between attempts; retry exhaustion surfaced as `CodeUnavailable`. Reads inside the handler see
the transaction's own uncommitted writes (`TestDoTx_HandlerReceivesTransactionalReaderWriter`).

Documented misuse: calling `Swap`, `Ping`, `Close`, or `Migrator` on the handler's
Reader/Writer.

---

## 4. Generic helpers (`generics.go`)

**Role.** Restore compile-time type safety at call sites without putting generics in the
interfaces (design decision D1). Each helper allocates a `T`, passes `&T` as `any` to the
interface method, and returns the typed value. They accept `Reader`/`Writer` — so they work
identically against `*DB`, `*SwapSafeDB`, a tx-scoped writer, or a mock.

| Function | Role |
|---|---|
| `LookupBy[T](ctx, r, id, opt...) (*T, error)` | Typed primary-key fetch; `(nil, CodeNotFound)` when absent. |
| `SearchWhere[T](ctx, r, where, args, opt...) ([]*T, error)` | Typed multi-row query; empty slice, not an error, when nothing matches. |
| `Create[T](ctx, w, *T, opt...) error` | Typed insert with hooks + `VetForWrite`. |
| `Update[T](ctx, w, *T, opt...) error` | Typed update; `WithWhereClause` carries the version predicate. |
| `Delete[T](ctx, w, *T, opt...) error` | Typed delete by primary key. |
| `DeleteWhere[T](ctx, w, where, args, opt...) error` | Typed bulk delete; no hooks. |

---

## 5. Options — complete catalogue

`Option` is `func(*options)`. Options are resolved per call by `getOpts` over
`getDefaultOptions`; a `nil` option is skipped. Construction-time options are resolved once in
`New` and frozen on the `DB`.

### 5.1 Construction-time options (`New` / `NewSwapSafe`)

| Option | Default | What it enables |
|---|---|---|
| `WithReadReplicas(replicas ...gorm.Dialector)` | none | Registers GORM DBResolver so `SELECT`s round-robin across replicas while transactions stay on the primary. Enables **read offloading**. |
| `WithOplogKeyID(keyID string)` | `""` | Names the key used to MAC oplog entries — the DB-level default, overridable per operation for **key-rotation windows**. Keeping it here means repositories never see infrastructure secrets (design decision D4). Empty ⇒ oplog signing unconfigured. |
| `WithSlowQueryThreshold(d)` | `200ms` | Sets the boundary above which a statement is logged at `Warn` as `"slow query"`. Enables **contention and gray-failure diagnosis**. |
| `WithMaxOpenConns(n)` | `0` (unlimited) | Caps total pooled connections — bounds DB-side resource consumption and back-pressures the app rather than the database. |
| `WithMaxIdleConns(n)` | `2` | Caps retained idle connections — trades reconnect cost against idle resource use. |
| `WithConnMaxLifetime(d)` | `0` (no limit) | Forces periodic connection recycling — the mechanism that lets a pool **pick up a failover / DNS change** instead of pinning to a dead primary. |
| `WithCircuitBreaker(cb CircuitBreaker)` | `nil` | Installs the breaker in front of every operation and `Ping`. Enables **fail-fast under a degraded database** instead of pile-on. |

### 5.2 Write-path options (per operation)

| Option | Default | What it enables |
|---|---|---|
| `WithSkipVetForWrite()` | off | Bypasses the `core.VetForWriter` check for one call. An explicit, auditable escape hatch for already-validated or system/migration writes. |
| `WithBeforeWrite(fn func(any) error)` | `nil` | Runs `fn(model)` before the statement; a non-nil return **aborts the write**. Enables last-mile normalization, cross-field checks, or a pre-write effect that must not be bypassed at a forgotten call site. |
| `WithAfterWrite(fn func(any) error)` | `nil` | Runs `fn(model)` after a successful statement. Because the write and the hook share the transaction handle inside `DoTx`, this is the mechanism for an **in-transaction side effect** (audit row, outbox enqueue, cache invalidation marker). |
| `WithColumns(cols ...string)` | `nil` (all non-zero fields) | Restricts `Update` to named columns — a **partial update / field mask**. This is the defence against GORM's zero-value ambiguity (writing only what you name) and against full-row clobbering. |
| `WithWhereClause(where string, args ...any)` | `""` | Appends a parameterized predicate to a read or an `Update`. On `Update` this is the **optimistic-locking primitive**: `WithWhereClause("version = ?", v)` turns the update into a compare-and-swap, and a stale version surfaces as `CodeNotFound` (zero rows affected). The layer imposes no version convention — this is the caller's contract (design decision D8). |
| `WithTableName(name string)` | `""` (GORM derives it) | Overrides the resolved table for one operation. Enables writing/reading the same Go model against an alternate table — sharded, partitioned, or migration-shadow tables. |

### 5.3 Oplog options (per operation)

| Option | Default | What it enables |
|---|---|---|
| `WithOplog()` | `false` | Writes a signed `OplogEntry` for this mutation using the same handle ⇒ **committed atomically with the data change** inside `DoTx`. This is the transactional-outbox / audit-trail write. The operation fails if the oplog write fails. Mutually exclusive with `WithOperation`. |
| `WithOperation(op *pbs.Operation)` | `nil` | Populates a caller-owned `Operation` (op type, `type_name` = table, protobuf-encoded value) instead of writing an entry. Enables the caller to **accumulate several operations across one transaction** and emit a *single* oplog entry for the whole unit of work via `NewOplogEntry`. Mutually exclusive with `WithOplog`. |
| `WithDomain(domain string)` | `"global"` | Sets the oplog entry's domain. The domain both selects the physical table (`oplog_entries_<domain>`) and scopes the `version` ordering. Enables **sharding of the audit/replication stream per package or aggregate group** (e.g. `key`, `provider`), so shards can be replicated and reconstructed independently. |
| `WithOplogKeyID(keyID)` | DB-level value | Per-operation override of the MAC key — supports key rotation without reopening the DB. |

**The two oplog styles.** `WithOplog` = "one entry per write"; `WithOperation` + `NewOplogEntry`
= "one entry per transaction, containing every operation in order". `README.md` selects the
second for cases such as `Key` + `KeyVersion` created atomically, where a per-write entry would
lose the transaction boundary.

### 5.4 Transaction options (`DoTx`)

| Option | Default | What it enables |
|---|---|---|
| `WithRetryLimit(n int)` | `3` | Bounds retry attempts. Exhaustion returns `CodeUnavailable`. Enables per-call-site tuning of how hard an operation fights for its transaction. |
| `WithBackoff(b Backoff)` | `ConstBackoff{20ms}` | Selects the delay curve. Passing `ExpBackoff` enables **exponential backoff with full jitter**, which is what breaks retry-storm synchronization. |

### 5.5 Option applicability matrix

| Option | `New` | Lookup/Search | Create | Update | Delete | DeleteWhere | `DoTx` | Oplog |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| `WithReadReplicas` | ✓ | | | | | | | |
| `WithSlowQueryThreshold` | ✓ | | | | | | | |
| `WithMaxOpenConns` / `WithMaxIdleConns` / `WithConnMaxLifetime` | ✓ | | | | | | | |
| `WithCircuitBreaker` | ✓ | | | | | | | |
| `WithOplogKeyID` | ✓ | | ✓ | ✓ | ✓ | ✓ | | ✓ |
| `WithTableName` | | ✓ | ✓ | ✓ | ✓ | ✓ | | ✓ |
| `WithWhereClause` | | ✓ | | ✓ | | | | |
| `WithColumns` | | | | ✓ | | | | |
| `WithBeforeWrite` / `WithAfterWrite` | | | ✓ | ✓ | ✓ | ✗ | | |
| `WithSkipVetForWrite` | | | ✓ | ✓ | ✓ | ✗ | | |
| `WithOplog` / `WithOperation` / `WithDomain` | | | ✓ | ✓ | ✓ | ✓ | | ✓ (`WithDomain`) |
| `WithRetryLimit` / `WithBackoff` | | | | | | | ✓ | |

---

## 6. Capability summary

What `internal/db` v1 provides, grouped by the property it achieves:

| Capability | Provided by |
|---|---|
| ORM/driver decoupling, mockable seam | `Reader` / `Writer` / `ReadWriter`, `Escape` as the only leak |
| Type-safe call sites | `generics.go` |
| Atomic units of work | `DoTx` + `TxHandler` + `runInTx` |
| Bounded, jittered retry of transient conflicts | `DoTx` loop + `isRetryable` + `Backoff` / `WithRetryLimit` / `WithBackoff` |
| Optimistic locking (lost-update prevention) | `WithWhereClause("version = ?", v)` + `WithColumns` + zero-rows ⇒ `CodeNotFound` |
| Partial updates / field masks | `WithColumns` |
| Pre-write invariant enforcement | `core.VetForWriter` invocation + `WithSkipVetForWrite` |
| In-transaction side effects | `WithBeforeWrite` / `WithAfterWrite` |
| Transactional audit / CDC with integrity | `WithOplog`, `WithOperation`, `NewOplogEntry`, `computeMAC` / `verifyMAC`, `WithOplogKeyID` |
| Audit-stream sharding and ordering | `WithDomain` + `(version, domain)` unique index |
| Typed error vocabulary | `wrapError` / `classifyDriverError` over `internal/errors` codes |
| Persistence observability | `gormLogger` + `WithSlowQueryThreshold` |
| Pool sizing and connection recycling | `WithMaxOpenConns` / `WithMaxIdleConns` / `WithConnMaxLifetime` |
| Fail-fast under degradation | `CircuitBreaker` + `WithCircuitBreaker` + `Ping` |
| Zero-downtime connection replacement | `SwapSafeDB` + `Swap` |
| Read offloading to replicas | `WithReadReplicas` (DBResolver) |
| Versioned, idempotent schema evolution | `Migration` / `Migrator` |
| Alternate-table targeting | `WithTableName` |

---

## 7. Known internal inconsistencies

Recorded here as facts about v1; their resolution is proposed in `gaps_analysis.md`.

1. **MAC function plumbing is unresolved.** `computeMAC`/`verifyMAC` take `macFn`/`verifyFn`
   parameters, but no option supplies them and `New` accepts only `WithOplogKeyID`. `CHANGELOG.md`
   records that `WithMacFn`/`WithVerifyFn`/`WithBackend` were removed in favour of "the DB is
   created with a key and a crypto orchestrator" — that crypto-orchestrator parameter does not
   exist in `New` or in `options`. The write path therefore cannot currently sign an entry.
2. **Stale option names in doc comments.** `db.go`, `swap_safe_db.go` and `generics.go` still
   reference `[WithOplogMessage]`, which no longer exists (it is `WithOplog`). `doc.go`'s quick
   start calls `db.WithOplogKey(hmacKey)` rather than `WithOplogKeyID`. `interfaces.go` mentions
   `WithBackend`, also removed.
3. **`OplogEntry.version` has no producer.** `NewOplogEntry` takes `version` as a parameter, and
   `README.md` specifies a ticketing mechanism to allocate gap-free per-domain versions — no
   `GetTicket`/`Redeem` API exists in the package.
4. **Oplog table sharding vs. `AutoMigrate`.** `writeToDB` targets `oplog_entries_<domain>`, but
   `OplogEntry.TableName()` returns the unsuffixed `oplog_entries` used by migration; nothing
   creates the per-domain tables.
5. **`DeleteWhere` option documentation conflicts.** `interfaces.go` lists oplog options as
   applicable while `db.go` lists only `WithTableName`; `interfaces.go` also refers to a
   `WithBackend` that does not exist.
6. **`internal/db/migrations/` does not exist** although `IMPLEMENTATION_PLAN.md` and `doc.go`
   place migration definitions there.
7. **Test-suite status.** `TESTCASES.md` marks §2–§9 IMPLEMENTED; those tests exercise bodies
   that currently panic, so they cannot pass until the stubs are filled. §10–§16 (generics,
   errors, backoff, migrator, oplog, logger, circuit breaker) are unwritten.
