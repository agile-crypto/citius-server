# `internal/db` — Persistent Storage Layer Specification (v3)

The implementation contract for the citius-server storage layer: a **thin** layer
over GORM that owns the connection, the transaction and the failure classification,
and hands repositories the `*gorm.DB` for everything else.

This document supersedes [`gorm-persistent-storage-spec.md`](./gorm-persistent-storage-spec.md)
(v2). The storage design it serves is *Citius storage — Mode 1 (centralised server)
v0.1* (`docs/storage/citius-storage-mode1-v0.1.html`), referred to below as **Mode 1**.
§8 lists what v2 specified and v3 removes, with the reason for each removal.

---

## 1. Scope contract

1. **It owns the connection, the transaction boundary and error meaning.** Opening
   and configuring the database, running a unit of work with retries, and turning
   driver errors into stable codes. Nothing else.
2. **Repositories use GORM directly.** The layer hands a `*gorm.DB` to a function
   through `Execute`. Queries, CRUD, field selection, version guards, `ON CONFLICT`
   and locking clauses are GORM calls written in the repository. The layer does not
   reshape GORM, and does not hide it.
3. **Mechanism, not policy.** The caller decides when to retry, which isolation
   level an operation needs, and which invariant a write must check.
4. **No application logic.** No audit log, outbox relay, cache, scheduler, state
   machine or reconciler. Mode 1 builds those above the layer, as ordinary tables
   written through `Execute`.

**Why thin.** v2 wrapped every GORM operation behind `Reader`/`Writer` to make
write-time invariants structural. The safety this bought (version guards, field
masks, timestamp stamping, vetting) is a few lines of GORM in a repository, and
the wrapper had to work against GORM in several places to provide it. A benchmark
of `KeyRepository.AddVersion` (branch `benchmark/comparing-with-raw-gorm`) put the
wrapper's cost at about 7 µs of CPU and one extra round trip per transaction. The
cost was acceptable; the maintenance of a second CRUD API over GORM was not.

**Import policy.** `internal/db` may import `citius-core/errors`, the stdlib and
`gorm.io/gorm`, and **no database driver**. Each dialect lives in its own package,
which is the only place its driver is named:

| Package | Links | Provides |
|---|---|---|
| `internal/db` | `gorm.io/gorm` | `Handle`, `DB`, `New(ctx, Driver, …)`, `DoTx`, `Execute`, options, breaker, logger, dialect-free error classification, `CheckRows`, the `Driver` interface |
| `internal/db/postgres` | `gorm.io/driver/postgres` (pgx) | `Open(ctx, dsn, …)`, `NewDriver(dialector)`, SQLSTATE classification, `DEFERRABLE` |
| `internal/db/sqlite` | `gorm.io/driver/sqlite` (`mattn/go-sqlite3`, cgo) | `Open(ctx, dsn, …)`, `NewDriver(dialector)`, result-code classification, isolation refusal, `query_only` read-only enforcement; the production configuration of §3.2 |

A binary links a driver only by importing its dialect package, so a build that
never opens SQLite carries no SQLite driver, and the Vault-plugin build, which
stores through `logical.Storage`, carries neither. None of these packages
imports a domain package (`key`, `policy`, `provider`, `service`, `app`,
`template`, `storage`).

**Repositories live in a storage adapter, not in the domain.** The domain packages
(`key`, `policy`, `provider`) define the repository interfaces and stay
storage-free. The SQL implementations live in one adapter package,
`internal/sqlstore`, the only package importing both a domain package and
`internal/db`:

```
internal/
  key/, policy/, provider/   domain: aggregates, repository interfaces, rules
  db/                        storage core
    postgres/, sqlite/       dialects
  sqlstore/                  SQL adapter: key.Repository, policy.Repository, … on db.Handle
```

- A binary that stores in SQL imports `sqlstore` and one dialect package; the
  adapter itself imports no dialect, so the binary chooses the driver.
- A binary that does not (the Vault plugin) imports neither, and links neither
  GORM nor a database driver through the domain.
- One adapter package for every aggregate, rather than one per aggregate:
  repositories share row conversions, the version-guard pattern and the
  transactions that span aggregates (a key, its versions and its policy in one
  `DoTx`). Files per aggregate (`key.go`, `policy.go`) keep it navigable.
- It is not named `gorm`, which would collide with `gorm.io/gorm` in every file.

The lint rules enforce the layout: the domain rules (`key-no-siblings` and its
siblings) deny `internal/db`, `internal/sqlstore` and `gorm.io`;
`sqlstore-no-dialect` denies the dialect packages and drivers in the adapter.

The Vault implementations (`vault_repository.go` in each domain package) still
live in the domain, which therefore links the Vault SDK. Moving them into a
`vaultstore` adapter on the same pattern makes the domain fully storage-free; it
is a separate change.

`mattn/go-sqlite3` is named in `internal/db/sqlite` alone, to read
`sqlite3.Error.Code`; PostgreSQL's SQLSTATE is read through the structural
`interface{ SQLState() string }`, so no pgx type is named. A change of SQLite
driver means revisiting `internal/db/sqlite` only.

---

## 2. Targets

| Dialect | Role | Notes |
|---|---|---|
| **PostgreSQL ≥ 15** | Production, clustered deployments | The source of truth for multi-replica Mode 1. |
| **SQLite (WAL)** | Production for single-node and local deployments; development; tests | Same schema and repositories. One process per database file (§3.1). |

Both are production dialects, so every repository test runs against both (§9).

**MVP: a single replica.** The first deliverable serves Mode 1 with one
citius-server replica. Cross-replica cache invalidation (`Notify`/`Listen`, §6) is
specified as an extension point but not implemented.

YugabyteDB, CockroachDB and other distributed SQL engines are out of scope.

---

## 3. Interface

```go
// Handle is what a repository depends on. *DB satisfies it, and so does the
// transaction-scoped handle DoTx passes to its handler.
type Handle interface {
    // Execute runs fn with the handle's *gorm.DB: the pool outside a
    // transaction, the transaction inside one. It applies the circuit breaker
    // and the query timeout around fn, and translates the error fn returns.
    Execute(ctx context.Context, fn func(tx *gorm.DB) error, opt ...Option) error

    // DoTx runs fn as one transaction, retried on a retryable failure (§4).
    DoTx(ctx context.Context, fn TxHandler, opt ...Option) error

    // IsTx reports whether the handle is transaction-scoped.
    IsTx() bool

    // Dialect reports the active dialect, for the portability rules of §5.2.
    Dialect() Dialect
}

type TxHandler func(ctx context.Context, tx Handle) error
```

`DoTx` hands the transaction back as a `Handle`, not as a `*gorm.DB`. A repository
method that takes a `Handle` therefore runs unchanged on its own or inside an
orchestrator's transaction, and uses the transaction through `Execute` like
anything else.

`*gorm.DB` must not escape `fn`. A repository that keeps it (in a struct field, a
goroutine, a closure that outlives the call) bypasses the breaker, the timeout and
the transaction boundary.

### 3.1 `DB` and `Driver`

| Element | Role |
|---|---|
| `postgres.Open(ctx, dsn, opt...)` / `sqlite.Open(ctx, dsn, opt...)` | Build the dialect's driver, configure it (§3.2), open, ping. Returns a live `*DB` or an error. |
| `db.New(ctx, driver, opt...)` | The constructor both call. Takes any `Driver`, so a caller can supply a hand-built dialector through `NewDriver` (tests, an existing `*sql.DB`). |
| `Ping(ctx)` | A real round trip under the breaker, for health checks. |
| `Close()` | Release the pool, and on SQLite the file lock. |
| `Underlying()` | The pool's `*gorm.DB`, outside the breaker, timeout and translation, for migration and test arrangement. Repositories use `Execute`. |
| `Migrate(ctx, migrations...)` | Apply pending migrations once (§7). |
| `TryAdvisoryLock` / `AdvisoryLock` | Cross-process mutual exclusion (§3.3). |

`Driver` is the seam a dialect implements; the layer holds the one it was opened
with, which is what scopes error classification to that dialect by construction:

```go
type Driver interface {
    Dialect() Dialect                         // reported by Handle.Dialect
    Dialector() gorm.Dialector
    ClassifyError(err error) errors.Code      // the dialect's vocabulary, or CodeUnknown
    CheckTxOptions(ctx, TxOptions) error      // refuse what the dialect cannot provide
    SQLTxOptions(TxOptions) *sql.TxOptions    // what BEGIN carries
    AfterBegin(ctx, tx *gorm.DB, TxOptions) error // DEFERRABLE, query_only
    BeforeEnd(ctx, tx *gorm.DB, TxOptions) error  // undo connection-level state
}
```

### 3.2 Dialect configuration owned by each dialect package

The layer, not the DSN author, sets what correctness depends on, and checks at
startup that it took effect.

**SQLite.** Every pooled connection runs with:

| Setting | Value | Why |
|---|---|---|
| `journal_mode` | `WAL` | Readers do not block the writer. |
| `foreign_keys` | `ON` | Off by default and per connection: without it FK constraints are silently not enforced. |
| `busy_timeout` | 5 s (configurable) | Wait for the writer instead of failing at once with `SQLITE_BUSY`. |
| transaction start | `IMMEDIATE` (`_txlock=immediate`) | Take the write lock at `BEGIN`. A deferred transaction that reads, then writes, can fail on lock upgrade in a way no wait resolves. This is also what makes `FOR UPDATE` safe to omit on SQLite (§5.2). |
| `synchronous` | `FULL` (configurable) | A committed key-state change survives power loss. |

At `Open`, the layer also takes an exclusive lock on a sidecar file
(`<db>.lock`, `flock`), and refuses to start if another process holds it. That
enforces Mode 1 §13: SQLite serves exactly one replica.

**PostgreSQL.** The DSN is used as given. TLS with certificate verification is the
deployment's to configure (Mode 1 §3.3).

**Both.** UTC `NowFunc`, `TranslateError: true`, the slog logger (§3.4),
`DisableNestedTransaction: false` (savepoints, §4.2), and the pool settings of
§3.5.

### 3.3 Advisory locks

```go
TryAdvisoryLock(ctx, key uint64) (unlock func() error, acquired bool, err error)
AdvisoryLock(ctx, key uint64) (unlock func() error, err error)
```

PostgreSQL: `pg_try_advisory_lock` / `pg_advisory_lock` on one connection the
layer pins for the lock's lifetime, released by `unlock` on that same connection.
SQLite: the process already holds the exclusive file lock of §3.2, so every key is
trivially held by the one process; both calls succeed and `unlock` is a no-op.

They exist for the migration runner (§7) and for any other single-runner job.
Leader election and fencing are built above the layer.

### 3.4 Logging

GORM's logs are bridged into the application's `slog.Logger` (`WithLogger`).
What the bridge provides over GORM's default logger:

- structured attributes (`elapsed_ms`, `rows`, `sql`, `slow_threshold_ms`) instead
  of plain text;
- the same handler, level and output as the rest of citius-server;
- request correlation: `ctx` reaches slog, so a handler that adds request or trace
  IDs ties a slow query to its request;
- operational levels: errors at Error except "record not found" (a normal
  outcome), slow statements at Warn above `WithSlowQueryThreshold` (default
  200 ms), every statement only under `WithDebug`, so production logs carry no
  SQL text by default.

### 3.5 Options

`Option` is `func(*options)`. Construction options are resolved once and frozen on
the handle; the others are resolved per call. An option a method does not use is
ignored.

| Option | Applies to | Effect |
|---|---|---|
| `WithMaxOpenConns(n)` | construction | Pool cap. Set explicitly in production. |
| `WithMaxIdleConns(n)` | construction | Idle cap (default 2). |
| `WithConnMaxLifetime(d)` | construction | Recycle connections, so the pool follows a failover or a credential rotation. |
| `WithCircuitBreaker(cb)` | construction | Fail fast with `ErrUnavailable` when the breaker is open (§3.6). |
| `WithLogger(l)` | construction | slog logger (default `slog.Default()`). |
| `WithSlowQueryThreshold(d)` | construction | Warn above `d`. |
| `WithDebug()` | construction | Log every statement. Never a production default. |
| `WithSQLiteBusyTimeout(d)`, `WithSQLiteSynchronous(mode)` | construction, SQLite | Override the §3.2 defaults. |
| `WithQueryTimeout(d)` | construction default, per call | Deadline on `Execute` and on a whole `DoTx` attempt. |
| `WithRetryLimit(n)` | `DoTx` | Retries after the first attempt (default 3). |
| `WithBackoff(b)` | `DoTx` | Delay curve (default `ConstBackoff{20ms}`). |
| `WithRetryable(fn)` | `DoTx` | Replace the retry classifier. |
| `WithTxIsolation(level)` | `DoTx` | Applied before the first statement. |
| `WithReadOnly()` | `DoTx` | Read-only transaction (§4.3). |
| `WithNestedTransaction()` | `DoTx` | Open a savepoint instead of joining (§4.2). |

### 3.6 `CircuitBreaker`

```go
type CircuitBreaker interface {
    Execute(ctx context.Context, fn func() error) error
    State() CircuitState // Closed, HalfOpen, Open
}
```

Guards the layer's own database edge (Mode 1's gray-failure case). When open,
`Execute`, `DoTx` and `Ping` return `ErrUnavailable` without touching the
database. Thresholds and trip policy are the implementation's, supplied by the
caller.

### 3.7 `Backoff`

`Next(attempt int) time.Duration`, with `ConstBackoff{Wait}` (default 20 ms) and
`ExpBackoff{Base, Cap}`: truncated exponential with full jitter,
`delay = rand[0, min(Cap, Base << attempt))`, defaults 20 ms and 1 s. Use
`ExpBackoff` for anything concurrent: the jitter is what breaks retry storms.

---

## 4. Transactions

### 4.1 `DoTx`

```
for attempt := 0; ; attempt++ {
    err := runInTx(ctx, fn, opts)          // BEGIN → fn → COMMIT / ROLLBACK
    if err == nil                 { return nil }
    if !retryable(err)            { return err }
    if attempt >= retryLimit      { return wrap(err, ErrUnavailable) }
    wait backoff.Next(attempt), or return wrap(ctx.Err(), ErrUnavailable)
}
```

- The default classifier retries `CodeConflict`: a lost version race
  (`ErrStaleVersion`), a serialization failure (`ErrSerializationFailure`) or a
  deadlock (`ErrDeadlock`). A repository that detects a lost version race returns
  it through `CheckRows` (§5.3), and the whole unit of work is re-run: re-read,
  re-validate, re-write (Mode 1 §10.1).
- Retry exhaustion is `CodeUnavailable` wrapping the last cause.
- `ctx` expiry ends the loop; cancellation is never swallowed.
- `runInTx` issues `BEGIN`/`COMMIT`/`ROLLBACK` itself rather than through GORM's
  `Transaction`, which discards the result of `Rollback`. A rollback that fails is
  logged and joined onto the returned error with the reason `ErrRollbackFailed`.
  The result carries the cause's code, so retryability and the gRPC status are the
  cause's (a deadlock whose rollback failed is still `CodeConflict`, `Aborted`).
- A panic in `fn` rolls back before propagating.

### 4.2 Joining and savepoints

On a transaction-scoped handle, `DoTx` **joins** by default: `fn` runs on the
existing transaction, with no `BEGIN`, no `COMMIT` and no retry loop, and its error
propagates to fail the whole unit of work. Retrying only the inner body would not
replay the caller's earlier statements.

`WithNestedTransaction()` opens a `SAVEPOINT` instead, rolled back to on error. The
outer transaction survives, and the inner attempt may be retried, each attempt
resuming from the savepoint. Outside a transaction the option has no effect.

### 4.3 Isolation and read-only

`READ COMMITTED` plus explicit version checks is the default, and what Mode 1 §10.1
specifies. `SERIALIZABLE` is available for multi-row invariants that version
checks do not cover. `READ ONLY DEFERRABLE` (PostgreSQL) is available for long
reports.

SQLite provides serializable behaviour only: `IsolationDefault` and
`IsolationSerializable` are accepted, every other level is `ErrNotImplemented`.

`WithReadOnly` is enforced on both dialects. PostgreSQL enforces it itself; on
SQLite the layer opens the transaction with `query_only` set, since the driver
accepts a read-only transaction and then executes writes in it.

### 4.4 Row timestamps

**Rows take the time of the statement that writes them**, from the process clock
(UTC), on both dialects. The layer does not fix a time at `BEGIN` and offers no
clock of its own: there is no `Handle.Now`. Representation and stamping are
specified in §4.5.

The rules:

1. **One clock read per row write.** GORM stamps the columns (§4.5); a repository
   that needs the value for anything else (the row MAC of Mode 1 D2, the value
   returned to the caller) reads it from the row after the write, never from a
   second clock read. Two reads for one write yield a MAC that never verifies.
2. **`create_time` is set on insert and never written again.** An update must not
   include it.
3. **On insert, `update_time = create_time`.** On update, `update_time` is the time
   of the updating statement.
4. **No database defaults.** A timestamp is set by citius-server, not by a column
   default evaluated on the database clock.
5. **Rows of one unit of work need not share a timestamp.** Equal timestamps are
   not a way to identify the rows of one operation; the request id carried by the
   API-level audit record is.

**Why statement time.** The v2 rule that every row of a transaction carries the
transaction's start time existed for the oplog hash chain, where `create_time` was
a hash input shared by an entry and the rows it described, and because the
PostgreSQL clock returned the transaction start for free. Both reasons are gone.
Statement time is closer to when the row was written, is fresh on every retry, and
cannot make one replica's `update_time` go backwards across successive updates of
a row, which a start time could when a transaction that began earlier wrote after
one that began later.

**The timestamps come from the replica's clock, not the database's.** With one
replica there is one clock. With several, two replicas' clocks can differ, so
timestamps from different replicas need not sort in commit order, and `update_time`
can decrease across updates written by different replicas. The rule that makes
this safe: **timestamps are recorded, never compared to decide correctness**, and
never used for ordering, incremental sync or caching. Ordering is by
`row_version`, version numbers and `change_seq`, as Mode 1 already specifies.
Hosts run NTP.

One exception: queries that select work by time against the database
(`due_at <= now()` for scheduled operations, Mode 1 §11) use the database clock in
SQL, so that a single clock decides what is due.

### 4.5 Timestamp representation

Persisted store messages (`proto/server/store/*.proto`) stay protobuf messages, so
that the Vault KV storage backend keeps encoding them with `proto.Marshal`. Their
time fields use **`caas.timestamp.v1.Timestamp`**
(`proto/server/timestamp/timestamp.proto`), a message wrapping
`google.protobuf.Timestamp`. API messages keep `google.protobuf.Timestamp`.

The Go package `internal/core/timestamp` adds what GORM needs to store the wrapper
in a native time column:

| Method | Role |
|---|---|
| `Value()` (`driver.Valuer`) | NULL for a nil or empty value; otherwise the time in **UTC, truncated to the microsecond** |
| `Scan()` (`sql.Scanner`) | Accepts `time.Time` and the text forms SQLite returns; **any other input is an error**, never a silent no-op |
| `GormDataType()` | Reports a time type: what makes GORM's `autoCreateTime` / `autoUpdateTime` stamp the field, and what each dialect maps to its time column (`timestamptz` on PostgreSQL, `datetime` on SQLite) |
| `New(t)`, `Now()` | Build a value already normalized, so the value in memory equals the value stored |

Microseconds is PostgreSQL's `timestamptz` precision; normalizing on write on both
dialects makes the value read back equal to the value written, whichever dialect
stores it. A stored `timestamptz` keeps its time-zone meaning, so a range filter
compares instants correctly whatever zone the argument carries.

**Stamping.** Time fields carry GORM's own tags, injected with `@gotags`:
`create_time` → `gorm:"not null;autoCreateTime"`, `update_time` →
`gorm:"not null;autoUpdateTime"`. GORM stamps them from `NowFunc` (UTC, set by
`Open`) on `Create`, on `Save` and on map updates through a model. Updates that do
not go through a model (raw SQL, `Exec`) do not stamp, and must set `update_time`
explicitly. Nullable times (`destroy_time`, `expire_time`) carry no tag.

`internal/core/timestamp` is a leaf: it imports the standard library
(`database/sql/driver`, interfaces only), the protobuf runtime and
`internal/errors`, and **not GORM**: GORM's interface is satisfied by method
signature alone, so the store messages do not pull GORM into binaries that never
store through it (the Vault plugin). The `core-timestamp-is-leaf` lint rule
enforces this. The column type is the dialect's mapping of GORM's `time`; in
production it is written in the migrations (§7). A stored value that does not scan
as a time is `CodeDataLoss`.

---

## 5. Errors and portability

### 5.1 Error translation

Every error leaving `Execute`, `DoTx`, `Ping` or the migration runner is an
`*errors.Error` from **citius-core/errors**, carrying a backend-neutral code. Callers
branch on the code with the core predicates (`errors.IsConflict`,
`errors.IsNotFound`, …), and the gRPC status is derived from it. SQL-specific
detail is a **reason**: a sentinel of `internal/db` (`reasons.go`) attached to the
error and matched with `stderrors.Is`. citius-server defines no error code of its
own. Callers never inspect driver strings.
Translation is dialect-scoped: SQLSTATE is read only on PostgreSQL, SQLite result
codes only on SQLite, so a PostgreSQL error can never be read as SQLite write
contention.

| Condition | Core code | Reason | Retried by default |
|---|---|---|:--:|
| `gorm.ErrRecordNotFound` | `CodeNotFound` | — | no |
| 23505 / `gorm.ErrDuplicatedKey` | `CodeAlreadyExists` | — | no |
| 23503 / `gorm.ErrForeignKeyViolated` | `CodeFailedPrecondition` | `ErrForeignKeyViolated` | no |
| 23502, 23514, 25006, other GORM validation sentinels, SQLite `CONSTRAINT` / `READONLY` | `CodeInvalidArgument` | — | no |
| 40001 | `CodeConflict` | `ErrSerializationFailure` | **yes** |
| 40P01 | `CodeConflict` | `ErrDeadlock` | **yes** |
| SQLite `BUSY` / `LOCKED` | `CodeConflict` | `ErrSerializationFailure` | **yes** |
| guarded `CheckRows`, zero rows | `CodeConflict` | `ErrStaleVersion` | **yes** |
| 08xxx, 57P01–03, connection refused, closed pool, context cancelled or expired | `CodeUnavailable` | — | no |
| 53xxx, 58xxx, XXxxx, SQLite `CORRUPT` / `NOTADB` / `IOERR` / `FULL` | `CodeDataLoss` | — | no |
| a ROLLBACK that itself failed | the cause's code | `ErrRollbackFailed` | as its cause |
| already an `*errors.Error` | code preserved, `Op` extended | — | as its code |
| anything else | `CodeInternal` | — | no |

The driver's own error stays reachable (`stderrors.Is` / `stderrors.As`, e.g. a
`*pgconn.PgError`), and the message reads `op: db: deadlock: <driver text>`.
`ErrMultipleRecords` is reserved (`CodeInternal`); nothing produces it yet.

`ErrStaleVersion` is never produced by translation: a lost compare-and-swap is a
statement that affected zero rows, which only the repository can interpret.

**SQLite `BUSY` in production.** With `busy_timeout` and immediate transactions,
`BUSY` means the writer lock was not obtained within the timeout. Retrying the unit
of work with backoff is the right response, which is why it shares the retryable
code and reason with PostgreSQL's serialization failure.

Classification runs in three stages: GORM sentinels, then the handle's
`Driver.ClassifyError`, then transport and context conditions. `CheckRows`
returns a statement error untranslated, since it is called inside `Execute`,
which translates what its function returns.

### 5.2 Portability between dialects

GORM already handles quoting, placeholders, `RETURNING` and `ON CONFLICT` on both
dialects. Repositories follow three rules for the rest:

1. **Write the shared subset by default.** Version-guarded updates, `ON CONFLICT`,
   `RETURNING`, CHECK and FK constraints, partial indexes.
2. **A PostgreSQL-only clause is allowed only where SQLite provides the same
   guarantee by construction**, and the repository says so in a comment. The main
   case is `FOR UPDATE`: the SQLite driver silently drops `clause.Locking`, which is
   safe because SQLite has a single writer and the layer starts every transaction
   `IMMEDIATE`, so the write lock is held from `BEGIN`.
3. **Anything without such an equivalent branches on `Handle.Dialect()`**, or is a
   layer feature implemented per dialect (advisory locks) or refused with
   `ErrNotImplemented`.

Known differences:

| Difference | PostgreSQL | SQLite |
|---|---|---|
| Row locks (`FOR UPDATE`, `NOWAIT`) | Supported | Dropped by the driver; database-level writer lock instead |
| `SKIP LOCKED` | Supported | Dropped; irrelevant with one process |
| Isolation levels | All | Serializable only |
| Advisory locks | Server-side | Process-level file lock (§3.3) |
| `LISTEN`/`NOTIFY` | Server-side | In-process only (§6) |
| Timestamp precision | Microseconds | As stored |
| Type strictness | Strict | Loose (use `STRICT` tables where the migration allows) |
| `ALTER TABLE` | Full | Limited; table rebuild for constraint changes (§7) |

### 5.3 Version guards in repositories

A version-guarded update is a GORM statement:

```go
res := tx.Model(&keyRow{}).
    Where("tenant_id = ? AND key_id = ? AND row_version = ?", t, k, observed).
    Updates(map[string]any{"primary_version": v, "row_version": observed + 1, "update_time": now})
```

The layer provides one helper so that every repository draws the same line between
"I lost a race" and "the row is gone", which v1 conflated:

```go
// CheckRows maps a zero rows-affected result to CodeConflict with reason
// ErrStaleVersion when guarded is true, and to CodeNotFound otherwise. It
// returns res.Error untranslated if set (Execute translates it).
func CheckRows(ctx context.Context, res *gorm.DB, guarded bool) error
```

The choice depends on whether a guard was used, not on why no row matched: one
`UPDATE … WHERE id = ? AND version = ?` cannot tell "no such row" from "stale
version", and the layer does not spend a second query to find out.

---

## 6. Extension point: notification on commit (not implemented)

Mode 1 §8 invalidates per-replica caches with `pg_notify` sent inside the write
transaction and a `LISTEN` on a dedicated connection. On SQLite, an in-process
event replaces it. Both would extend the interfaces as follows:

```go
// On Handle, inside a transaction: queue a notification. It is delivered only if
// the transaction commits.
Notify(ctx context.Context, channel, payload string) error

// On DB: receive notifications until ctx ends.
Listen(ctx context.Context, channel string) (<-chan Notification, error)
```

| Dialect | `Notify` | `Listen` |
|---|---|---|
| PostgreSQL | `SELECT pg_notify($1, $2)` in the transaction; delivered by the server on commit | One connection outside the pool (PgBouncer in transaction mode does not pass `LISTEN`), opened from the DSN with pgx |
| SQLite | Appended to the transaction-scoped handle; published by `runInTx` only after a successful `COMMIT`, discarded on rollback | An in-process hub owned by `DB`, valid because one process owns the file (§3.2) |

Expected properties, stated now so the implementation inherits them: delivery is
**not guaranteed** on either dialect (a disconnected listener or a full subscriber
drops messages), so notifications only wake readers and correctness comes from
reading the change table; payloads are limited to 8 KB on both dialects; delivery
follows commit order.

**Status:** not implemented. The MVP runs a single replica, where the writing
replica evicts its own cache entries. The interface and the choice between this
design and a plain `AfterCommit(func())` callback are decided when cross-replica
invalidation is implemented.

---

## 7. Migrations

`DB.Migrate(ctx, migrations...)` applies pending migrations in order and once:

- **Single runner.** On PostgreSQL, under an advisory lock (§3.3), so N replicas
  starting together apply them once. On SQLite, the process file lock already
  guarantees it.
- **Recorded state.** Applied versions and a dirty flag are kept in a
  `schema_migrations` table. A failed migration leaves the schema marked dirty, and
  startup refuses to proceed on a dirty schema.
- **One source, both dialects** (Mode 1 O7). Migrations are written in the DDL
  subset both dialects accept. Where they must differ, a migration carries one body
  per dialect.
- **Library.** The runner wraps an existing migration library rather than
  implementing its own; the layer adds only the lock and the dirty-state check. The
  choice of library (goose, golang-migrate, atlas) is open.

Seeding of reference rows is an ordinary migration using
`INSERT … ON CONFLICT DO NOTHING`. Business data is never seeded.

---

## 8. Removed since v2, and why

| Removed | Reason |
|---|---|
| `Reader`, `Writer`, `ReadWriter` and their CRUD methods (`LookupByID`, `LookupWhere`, `FindWhere`, `Query`, `ScanRows`, `Create`, `Update`, `Delete`, `DeleteWhere`, `Exec`), the generic helpers, `Rows` | Repositories use GORM directly through `Execute`. Maintaining a second CRUD API over GORM was judged not worth the safety it encoded. |
| Write shaping and result shaping options: `WithVersion`/`WithVersionColumn`, `WithFieldMasks`, `WithNullPaths`, `WithOnConflict`, `WithLockForUpdate`, `WithReturnRowsAffected`, `WithSkipDefaultTransaction`, `WithWhereClause`, `WithLimit`, `WithOrder`, `WithTableName` | Each is one GORM call in a repository (`Where`, `Select`, `clause.OnConflict`, `clause.Locking`, `RowsAffected`, `Limit`, `Order`, `Table`). `CheckRows` (§5.3) keeps the one piece of shared meaning. |
| `WithVetForWrite`, `WithSkipVetForWrite`, automatic `core.VetForWriter` invocation | With no write choke point, repositories call `VetForWrite` themselves before writing. |
| Automatic `create_time`/`update_time` stamping by the layer, and `Handle.Now` | Statement time needs no transaction state, so a clock on the handle adds nothing. GORM's own tags stamp the columns (§4.5). |
| `internal/dbv2/timestamp` (code copied from HashiCorp Boundary) | Replaced by `internal/core/timestamp`, written anew: BUSL-licensed code is not carried; the column was `timestamp without time zone`, which made range filters with a non-UTC argument miss rows; `Scan` ignored unknown input silently. |
| Write hooks: `WithBeforeWrite`, `WithAfterWrite`, `WithHooksRetries` | Their purpose (in-transaction audit and outbox writes) is met by writing the same statements in the `DoTx` handler. The hooks also carried three special rules (forbidden inside a transaction, a separate retry policy, incompatible with `WithOplog`). |
| The whole oplog: `Ticketer`, `Oplog`, `WithDomain`, `WithOperation`, `WithOplog`, `WithOplogMetadata`, `WithTicket`, `WithOplogWrapper`, `WithOplogKeyName`, `WithHasher`; `ErrTicketNotFound`, `ErrTicketAlreadyRedeemed`; `internal/oplog`, `internal/wrapping`, `proto/server/store/oplog.proto` | **Serialization:** the per-domain ticket made each domain single-writer, while citius-server only needs operations serialized per aggregate, which version guards already give. **Audit:** production key managers audit at the API level (one record per request, including reads, crypto operations and denials, which a storage-mutation log cannot see), and protect the trail by sending it to a sink outside the database operators' reach, not by an in-database hash chain. Mode 1 places audit in an `audit_outbox` table written in the business transaction, with the sink designed separately (O5). **Integrity:** Mode 1 protects rows with a MAC per row (D2), computed by the application. **Replication and recovery:** PostgreSQL replication and PITR, not replay of row images. |
| Read replicas: `WithReadReplicas`, `WithPrimary`, `WithLSNWait` | Mode 1 D9: read replicas are never used on the crypto path. Console reads may use one later, without routing inside the layer. |
| `SwapSafeDB` | Not required by Mode 1. `WithConnMaxLifetime` covers credential rotation and failover. |
| `Escape` | Superseded by `Execute`, which is now the normal path rather than a hatch. |
| Storage-specific error codes (`CodeStaleVersion`, `CodeSerializationFailure`, `CodeDeadlock`, `CodeForeignKeyViolated`, `CodeMultipleRecords`, `CodeFailedRollback`) and the server's own `internal/errors` in the storage packages | citius-core/errors keeps only backend-neutral codes; SQL detail is a sentinel reason on a core-coded error (§5.1, docs/error-split-plan.md). A failed rollback now carries its cause's code (gRPC status of the cause, not `Internal`). |
| `db.Open(ctx, dialect, dsn)`, and the two GORM drivers imported by the core | Every binary linked both drivers. Each dialect now has its own package and `Open` (§1), and the core takes a `Driver`. |
| `PreMigrationHook`, `WithMigrationLock` as options | The migration runner owns its lock (§7). A pre-migration check is code in the migration itself. |
| SQLite as a test-only dialect | SQLite is a production dialect (§2). |
| One timestamp per transaction (the transaction start time, read with `SELECT CURRENT_TIMESTAMP` on PostgreSQL) | It existed for the oplog hash chain, which is removed. Rows now take statement time from the process clock (§4.4): no round trip, fresh on every retry, and no backwards `update_time` from a transaction that began earlier but wrote later. |

---

## 9. Testing

- **Layer tests** run on SQLite always, and on PostgreSQL in CI (`POSTGRES=1`,
  container from `internal/db/test/postgres.sh`). Both are required in CI.
- **Repository tests** (`internal/sqlstore`) run against both dialects, through the real layer. There is
  no mock of the layer: `*gorm.DB` is not mockable usefully, and SQLite makes a
  real database cheap.
- **Mocks live at the repository level.** Services and orchestrators depend on
  repository interfaces, which are mocked with `gomock`.
- Tests that depend on PostgreSQL-only behaviour (40001 retries, `READ ONLY
  DEFERRABLE`, advisory locks across connections) are marked `[PG]` and skip
  without a server.

---

## 10. Implementation order

| Phase | Content | Status |
|---|---|---|
| **A — Reshape** | `Handle` with `Execute`, `DoTx`, `IsTx`, `Dialect`; removals of §8; `CheckRows` | This change |
| **B — SQLite production config** | Pragmas and checks of §3.2, process file lock, `WithReadOnly` via `query_only` | Next |
| **C — Locks and migrations** | Advisory locks (§3.3), migration runner (§7) | After B |
| **D — Repositories** | `key`, `policy`, `provider` repositories in `internal/sqlstore`, on `Execute`, tested on both dialects. `sqlstore.KeyRepository` exists as a stub returning `CodeNotImplemented` | After A |
| **E — Notification on commit** | §6 | When cross-replica invalidation is needed |

Acceptance conditions:

1. `*gorm.DB` appears in the layer's API only as the argument of `Execute`'s
   function, and in `DB.Underlying` for migration and test arrangement.
2. No repository stores a `*gorm.DB` beyond the `Execute` call that received it.
3. Every repository test passes on SQLite and PostgreSQL.
4. No domain package links GORM or a database driver (`go list -deps`).
