# DB Layer Abstraction — Subtask 2: `internal/db` Package Design

## Context

Subtask 1 produced the requirements (REQ-01 through REQ-12). This document designs the concrete
`internal/db` package that fulfils them. The package is a new GORM-backed abstraction layer;
no DB code currently exists in the project. The module is `github.ibm.com/citius/citius-server`
(Go 1.25).

---

## Design Decisions

### D1 — Generic methods vs `any` in interfaces

**Chosen: `any` in interface methods + generic standalone functions as ergonomic wrappers.**

Go interfaces prohibit generic methods. Repositories must depend on `Reader`/`Writer` interfaces
(REQ-01), so those interfaces must use `any`. Package-level generic functions (`LookupBy[T]`,
`Create[T]`, etc.) wrap the `any`-typed calls, providing compile-time type safety at call sites
without breaking mockability. This is the same approach used by HashiCorp Boundary's `dbw`.

### D2 — `DoTx` placement

**Chosen: method on `Writer` interface, implemented by `*DB`.**

`DoTx` is defined on `Writer` rather than as a standalone function because the transaction scope
is a write concern — reads inside a transaction share the same `*gorm.DB` handle routed through
the `Reader` passed to `TxHandler`. Placing `DoTx` on `Writer` keeps the `ReadWriter` interface
sufficient for all repository usage (no need to pass a bare `*DB` to a repository). Mocks that
only need read-path testing implement `Writer.DoTx` as a pass-through (call handler directly).

### D3 — `db.OpType` vs reusing `core.WriteOp`

**Chosen: reuse `core.WriteOp` directly.**

`internal/db` must import `internal/core` to call `VetForWriter.VetForWrite(ctx, core.WriteOp)`.
Defining a parallel `db.OpType` would duplicate semantics and require a conversion on every call.
Since `core` is already a leaf import with no domain dependencies, importing it from `db` is sound.

### D4 — Oplog HMAC key location

**Chosen: DB-level via `WithOplogKey(key []byte)` on `New()`, with per-operation override.**

The HMAC key is a deployment secret (same lifecycle as DB credentials). Requiring it on every write
call leaks infrastructure into every repository. The `DB` holds the default; per-operation override
is available for key-rotation windows via a write-time option.

### D5 — Migration placement

**Chosen: `Migrator` type inside `internal/db`, exposed via `DB.Migrator()` accessor.**

A `db/migrate` sub-package would either depend on `internal/db` (circular) or duplicate GORM setup.
Co-location lets `Migrator` access `*gorm.DB` directly. Sub-packages are warranted only when the
sub-concern is independently useful — migrations are not.

### D6 — Swap-safe connection mechanism

**Chosen: separate `SwapSafeDB` type that embeds `*DB` and owns the mutex.**

`DB` is a plain GORM wrapper with no mutex and no `Swap` method. `SwapSafeDB` embeds `*DB` and
adds a `sync.RWMutex`. It overrides every `Reader`/`Writer` method to hold `mu.RLock()` during
execution, and implements `Swap` by taking `mu.Lock()`, replacing `DB.gdb`, releasing the lock,
then closing the old connection. This separation means callers that do not need hot-swap (tests,
single-server deployments) use `*DB` directly without paying any locking cost; callers that do
use `*SwapSafeDB`. Both satisfy `ReadWriter`.

### D7 — `Reader.DB()` in the interface

**Chosen: NOT in the interface. Replaced by `Escape` on `*DB` and `*SwapSafeDB`.**

Exposing `*gorm.DB` from `Reader` leaks GORM into the interface and forces mocks to implement it.
The `Escape` method provides the escape hatch when Reader/Writer is insufficient, with the
additional safety that `SwapSafeDB.Escape` holds the read lock for the duration of the call.

### D8 — No provided base model types (`TimestampedModel`, `VersionedModel`)

**Chosen: removed. Domain models define their own fields; no DB-layer base types or marker interfaces.**

Base embed types couple domain models to the DB package, violating the boundary between
infrastructure and domain. Domain models already carry their own `PublicId`, `CreateTime`, etc.
fields (defined by proto-generated store types). Optimistic locking is not handled automatically
by the DB layer — it is the responsibility of the caller, who can use `WithColumns` and
`WithWhereClause` options to express a version predicate explicitly on a given `Update` call.

### D9 — `TxHandler` signature

**Chosen: `func(ctx context.Context, r Reader, w Writer) error` — error return retained.**

The handler returns an error directly to `DoTx`. A non-nil return triggers rollback; nil triggers
commit. This is the conventional Go pattern and is consistent with how every other function in the
codebase signals failure. The `Reader` and `Writer` are kept separate in the signature to make
explicit which operations are reads and which are writes within the transaction body.

---

## Package Layout

```
internal/db/
├── doc.go              Package documentation and import policy
├── interfaces.go       Reader, Writer, ReadWriter interfaces; TxHandler type
├── db.go               DB struct, New(), all exported methods (no mutex, no Swap)
├── swap_safe_db.go     SwapSafeDB struct, Swap(), all overriding Reader/Writer/Escape methods
├── options.go          Option type, options struct, all WithXxx constructors
├── errors.go           wrapError, isRetryable, classifyDriverError (unexported)
├── tx.go               Backoff interface, ConstBackoff, ExpBackoff
├── oplog.go            OplogMessage, OplogEntry, VerifyOplogEntry, computeHMAC
├── migrate.go          Migration, Migrator, DB.Migrator()
├── circuit_breaker.go  CircuitBreaker interface, CircuitState
├── generics.go         LookupBy[T], SearchWhere[T], Create[T], Update[T], Delete[T], DeleteWhere[T]
└── logger.go           gormLogger (implements gorm.logger.Interface), newGORMLogger
```

**Import rule:** `internal/db` may only import `internal/core`, `internal/errors`, the stdlib,
and the declared third-party deps. It MUST NOT import any domain package (`key`, `policy`,
`provider`, `service`, `app`, `template`, `storage`).

---

## `interfaces.go`

```go
package db

// TxHandler is executed inside a transaction by Writer.DoTx.
// r and w are scoped to the transaction and must not be used after the handler returns.
// A non-nil return triggers rollback; nil triggers commit.
type TxHandler func(ctx context.Context, r Reader, w Writer) error

// Reader abstracts the read side of a DB handle. Repositories depend on Reader,
// never on *gorm.DB.
type Reader interface {
    // LookupById populates dest (pointer to a GORM model) by primary key.
    // Returns CodeNotFound if no row matches.
    LookupById(ctx context.Context, dest any, id string, opt ...Option) error

    // SearchWhere populates dest (pointer to a slice of GORM models) with all
    // rows matching where/args. Returns an empty slice when nothing matches.
    SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error
}

// Writer abstracts the write side of a DB handle. Repositories depend on Writer,
// never on *gorm.DB.
type Writer interface {
    // Create inserts value.
    // Calls withBeforeWrite(value), VetForWrite(ctx, core.OpCreate), then the INSERT,
    // then withAfterWrite(value). Returns CodeAlreadyExists on unique constraint violation.
    Create(ctx context.Context, value any, opt ...Option) error

    // Update saves value.
    // Calls withBeforeWrite(value), VetForWrite(ctx, core.OpUpdate), then the UPDATE,
    // then withAfterWrite(value).
    // Returns CodeNotFound if no row matches.
    // Pass WithColumns to restrict to specific columns (partial update).
    // Pass WithWhereClause to add predicates (e.g. a version check for optimistic locking).
    Update(ctx context.Context, value any, opt ...Option) error

    // Delete removes the record by primary key.
    // Calls withBeforeWrite(value), VetForWrite(ctx, core.OpDelete), then the DELETE,
    // then withAfterWrite(value). Returns CodeNotFound if no row matches.
    Delete(ctx context.Context, value any, opt ...Option) error

    // DeleteWhere removes all records matching where/args.
    // model is an empty struct instance used for GORM table resolution.
    DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error

    // DoTx executes handler inside a retryable transaction.
    // The Reader and Writer passed to handler are scoped to the transaction.
    // On serializable/deadlock errors it retries up to opts.withRetryLimit times.
    // After handler returns, the accumulated writer error determines commit vs rollback.
    DoTx(ctx context.Context, handler TxHandler, opt ...Option) error
}

// ReadWriter composes Reader and Writer. Used for repositories that need both.
type ReadWriter interface {
    Reader
    Writer
}

// Compile-time assertions in db.go:
//   var _ ReadWriter = (*DB)(nil)
//   var _ ReadWriter = (*SwapSafeDB)(nil)
```

---

## `db.go` — `DB` Struct and Methods

`DB` is the plain GORM wrapper. It has no mutex and no `Swap` — swap safety is provided by
`SwapSafeDB`. Use `*DB` directly when hot-swapping is not needed (tests, single-node services).

```go
package db

// DB wraps *gorm.DB and implements ReadWriter.
// It has no mutex; use SwapSafeDB when hot-swap safety is required.
type DB struct {
    gdb  *gorm.DB  // underlying GORM handle; direct field access within package
    opts options    // resolved at construction, immutable after New
}

var _ ReadWriter = (*DB)(nil)

// New opens a GORM connection using dialector, applies opts, configures
// the connection pool, registers DBResolver for read replicas (if any),
// installs the structured logger, and confirms connectivity via Ping.
//
//   const op errors.Op = "db.New"
func New(ctx context.Context, dialector gorm.Dialector, opt ...Option) (*DB, error)

// Escape calls fn with the raw *gorm.DB and the provided options.
// Use when Reader/Writer does not expose the GORM feature you need
// (e.g. Joins, Preload, raw SQL). Do NOT call from the service layer.
//
// SwapSafeDB.Escape wraps this call under a read lock. On bare *DB,
// no lock is taken — caller is responsible for synchronisation if needed.
//
//   const op errors.Op = "db.(*DB).Escape"
func (db *DB) Escape(fn func(*gorm.DB, ...Option) error, opt ...Option) error

// Ping verifies the database connection is alive.
// If a CircuitBreaker is configured and open, returns CodeUnavailable immediately.
//
//   const op errors.Op = "db.(*DB).Ping"
func (db *DB) Ping(ctx context.Context) error

// Migrator returns a Migrator bound to this DB's underlying connection.
func (db *DB) Migrator() *Migrator

// Close closes the underlying sql.DB.
//
//   const op errors.Op = "db.(*DB).Close"
func (db *DB) Close() error

// --- Reader ---
//   const op errors.Op = "db.(*DB).LookupById"
func (db *DB) LookupById(ctx context.Context, dest any, id string, opt ...Option) error

//   const op errors.Op = "db.(*DB).SearchWhere"
func (db *DB) SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error

// --- Writer ---
//   const op errors.Op = "db.(*DB).Create"
func (db *DB) Create(ctx context.Context, value any, opt ...Option) error

//   const op errors.Op = "db.(*DB).Update"
func (db *DB) Update(ctx context.Context, value any, opt ...Option) error

//   const op errors.Op = "db.(*DB).Delete"
func (db *DB) Delete(ctx context.Context, value any, opt ...Option) error

//   const op errors.Op = "db.(*DB).DeleteWhere"
func (db *DB) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error

//   const op errors.Op = "db.(*DB).DoTx"
func (db *DB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error
```

### `Create` execution order (canonical for all single-row writes)

```
const op errors.Op = "db.(*DB).Create"

1. CircuitBreaker.Execute (if configured) — return CodeUnavailable if open
2. opts.withBeforeWrite(value) — if non-nil; return error on failure
3. if !opts.withSkipVetForWrite && value implements core.VetForWriter:
       value.VetForWrite(ctx, core.OpCreate) — wrap with CodeInvalidArgument on failure
4. db.gdb.WithContext(ctx).Create(value) — wrapError on GORM/driver failure
5. opts.withAfterWrite(value) — if non-nil; return error on failure
6. if opts.withOplogMessage != nil:
       writeOplogEntry(ctx, db.gdb, opts, value)
```

`Update` and `Delete` follow the same hook ordering (step 2 = `withBeforeWrite`, step 5 = `withAfterWrite`);
VetForWrite is called with `core.OpUpdate` or `core.OpDelete` respectively.

### `Update` detail

```
3b. result = g.Model(value).
        Where(opts.withWhereClause, opts.withWhereArgs...).  // caller-supplied predicate
        Select(cols).                                         // WithColumns or all non-zero
        Updates(value)
    if result.RowsAffected == 0:
        return errors.New(ctx, op, errors.CodeNotFound, "no rows updated")
```

Optimistic locking is the caller's responsibility. A repository that needs it passes
`WithWhereClause("version = ?", currentVersion)` and includes `version = version + 1`
in the update map — the DB layer imposes no convention on version fields.

### `DoTx` execution order

```
const op errors.Op = "db.(*DB).DoTx"

for attempt := 0; ; attempt++ {
    err := db.runInTx(ctx, handler, opts)
    if err == nil { return nil }
    if !isRetryable(err) { return errors.Wrap(ctx, op, err) }
    if attempt >= opts.withRetryLimit {
        return errors.Wrap(ctx, op, err, errors.WithCode(errors.CodeUnavailable))
    }
    select {
    case <-ctx.Done():
        return errors.New(ctx, op, errors.CodeUnavailable, "context cancelled during retry")
    case <-time.After(opts.withBackoff.Next(attempt)):
    }
}
```

```
runInTx (unexported):
    const op errors.Op = "db.runInTx"
    tx := db.gdb.WithContext(ctx).Begin()
    if tx.Error != nil { return wrapError(ctx, op, tx.Error) }
    txDB := &DB{gdb: tx, opts: db.opts}
    if err := handler(ctx, txDB, txDB); err != nil {
        _ = tx.Rollback()
        return errors.Wrap(ctx, op, err)
    }
    if err := tx.Commit().Error; err != nil {
        return wrapError(ctx, op, err)
    }
    return nil
```

`txDB` is a shallow copy of the receiver with `gdb` replaced by the transaction-scoped `*gorm.DB`.
It satisfies both `Reader` and `Writer` (and therefore `ReadWriter`) and is passed as both
arguments to `TxHandler`. `Swap`, `Ping`, `Close`, and `Migrator` are available on the copy but
callers must not invoke them inside a transaction handler — this is a documented misuse.

---

## `swap_safe_db.go` — `SwapSafeDB`

```go
package db

// SwapSafeDB embeds *DB and adds a sync.RWMutex so that Swap() can atomically
// replace the underlying connection without a data race on any concurrent
// Reader or Writer call.
//
// Use SwapSafeDB for long-lived production services that require zero-downtime
// database connection replacement (e.g. credential rotation, replica promotion).
// Use *DB directly for tests and services that do not need hot-swap.
type SwapSafeDB struct {
    mu sync.RWMutex
    *DB
}

var _ ReadWriter = (*SwapSafeDB)(nil)

// NewSwapSafe constructs a SwapSafeDB from an existing *DB.
//
//   const op errors.Op = "db.NewSwapSafe"
func NewSwapSafe(db *DB) *SwapSafeDB

// Swap atomically replaces the underlying *gorm.DB with newDB.
// Acquires an exclusive write lock (all in-flight operations complete first),
// replaces DB.gdb, releases the lock, then closes the old connection.
// Returns CodeInvalidArgument if newDB is nil.
//
//   const op errors.Op = "db.(*SwapSafeDB).Swap"
func (s *SwapSafeDB) Swap(ctx context.Context, newDB *gorm.DB) error

// Escape acquires a read lock, calls DB.Escape(fn, opt...), then releases the lock.
// This guarantees fn executes against a stable *gorm.DB even if Swap is called
// concurrently on another goroutine.
//
//   const op errors.Op = "db.(*SwapSafeDB).Escape"
func (s *SwapSafeDB) Escape(fn func(*gorm.DB, ...Option) error, opt ...Option) error

// --- Reader overrides (each acquires mu.RLock before delegating to DB) ---
func (s *SwapSafeDB) LookupById(ctx context.Context, dest any, id string, opt ...Option) error
func (s *SwapSafeDB) SearchWhere(ctx context.Context, dest any, where string, args []any, opt ...Option) error

// --- Writer overrides (each acquires mu.RLock before delegating to DB) ---
func (s *SwapSafeDB) Create(ctx context.Context, value any, opt ...Option) error
func (s *SwapSafeDB) Update(ctx context.Context, value any, opt ...Option) error
func (s *SwapSafeDB) Delete(ctx context.Context, value any, opt ...Option) error
func (s *SwapSafeDB) DeleteWhere(ctx context.Context, model any, where string, args []any, opt ...Option) error
func (s *SwapSafeDB) DoTx(ctx context.Context, handler TxHandler, opt ...Option) error
```

Every `SwapSafeDB` override follows this single pattern:

```go
func (s *SwapSafeDB) Create(ctx context.Context, value any, opt ...Option) error {
    s.mu.RLock()
    defer s.mu.RUnlock()
    return s.DB.Create(ctx, value, opt...)
}
```

`Swap` is the inverse:

```go
func (s *SwapSafeDB) Swap(ctx context.Context, newDB *gorm.DB) error {
    const op errors.Op = "db.(*SwapSafeDB).Swap"
    if newDB == nil {
        return errors.New(ctx, op, errors.CodeInvalidArgument, "newDB must not be nil")
    }
    s.mu.Lock()
    old := s.DB.gdb
    s.DB.gdb = newDB
    s.mu.Unlock()
    if sqlDB, err := old.DB(); err == nil {
        _ = sqlDB.Close()
    }
    return nil
}
```

---

## `options.go`

```go
package db

type Option func(*options)

type options struct {
    // Construction-time options (meaningful only in New / NewSwapSafe)
    withReadReplicas       []gorm.Dialector  // default: nil
    withOplogKey           []byte            // default: nil (oplog disabled)
    withSlowQueryThreshold time.Duration     // default: 200ms
    withMaxOpenConns       int               // default: 0 (unlimited)
    withMaxIdleConns       int               // default: 2
    withConnMaxLifetime    time.Duration     // default: 0 (no limit)
    withCircuitBreaker     CircuitBreaker    // default: nil

    // Per-operation write options
    withSkipVetForWrite    bool              // default: false
    withBeforeWrite        func(any) error   // default: nil — called before every write
    withAfterWrite         func(any) error   // default: nil — called after every write
    withOplogMessage       *OplogMessage     // default: nil
    withColumns            []string          // default: nil (update all non-zero)
    withTableName          string            // default: "" (GORM derives from model)

    // Read options
    withWhereClause        string            // default: ""
    withWhereArgs          []any             // default: nil

    // DoTx options
    withRetryLimit         int               // default: 3
    withBackoff            Backoff           // default: ConstBackoff{Wait: 20ms}
}

func getDefaultOptions() options {
    return options{
        withSlowQueryThreshold: 200 * time.Millisecond,
        withMaxIdleConns:       2,
        withRetryLimit:         3,
        withBackoff:            ConstBackoff{Wait: 20 * time.Millisecond},
    }
}

func getOpts(opt ...Option) options {
    opts := getDefaultOptions()
    for _, o := range opt {
        if o != nil {
            o(&opts)
        }
    }
    return opts
}

// Construction-time
func WithReadReplicas(replicas ...gorm.Dialector) Option
func WithOplogKey(key []byte) Option
func WithSlowQueryThreshold(d time.Duration) Option
func WithMaxOpenConns(n int) Option
func WithMaxIdleConns(n int) Option
func WithConnMaxLifetime(d time.Duration) Option
func WithCircuitBreaker(cb CircuitBreaker) Option

// Per-operation write
func WithSkipVetForWrite() Option

// WithBeforeWrite registers a hook called before every write (Create/Update/Delete).
// The argument is the model being written. Return a non-nil error to abort the write.
func WithBeforeWrite(fn func(any) error) Option

// WithAfterWrite registers a hook called after every successful write.
// The argument is the model that was written. Return a non-nil error to signal
// a post-write failure (the write has already been committed).
func WithAfterWrite(fn func(any) error) Option

func WithOplogMessage(m *OplogMessage) Option
func WithColumns(cols ...string) Option          // restrict Update to specific columns
func WithTableName(name string) Option

// Read
func WithWhereClause(where string, args ...any) Option

// DoTx
func WithRetryLimit(n int) Option
func WithBackoff(b Backoff) Option
```

---

## `tx.go`

```go
package db

// Backoff controls the delay between DoTx retries.
type Backoff interface {
    // Next returns the delay before retry attempt (zero-indexed).
    Next(attempt int) time.Duration
}

// ConstBackoff waits a fixed duration between every retry.
type ConstBackoff struct {
    Wait time.Duration
}

func (c ConstBackoff) Next(_ int) time.Duration { return c.Wait }

// ExpBackoff implements truncated exponential backoff with full jitter.
//   ceiling = min(Cap, Base << attempt)
//   delay   = random(0, ceiling)
// Ref: https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/
type ExpBackoff struct {
    Base time.Duration // starting delay (default: 20ms)
    Cap  time.Duration // maximum delay (default: 1s)
}

func (e ExpBackoff) Next(attempt int) time.Duration

// Backoff is the only type defined in tx.go beyond the interface.
// txReader and txWriter do not exist; runInTx passes a *DB copy as both r and w.
```

---

## `errors.go`

```go
package db

// wrapError converts a GORM or driver error to a domain *errors.Error.
// Called by every Reader and Writer method before returning.
func wrapError(ctx context.Context, op errors.Op, err error) error

// isRetryable returns true for errors that DoTx should retry.
// Detects: Postgres SQLSTATE 40001 (serialization failure), 40P01 (deadlock),
// SQLite SQLITE_BUSY (5), SQLITE_LOCKED (6).
func isRetryable(err error) bool

// classifyDriverError maps driver-level errors not surfaced as GORM sentinels
// to domain error codes via string/numeric code inspection.
func classifyDriverError(err error) errors.Code
```

### Mapping table

| Condition | Domain Code |
|---|---|
| `gorm.ErrRecordNotFound` | `CodeNotFound` |
| `gorm.ErrDuplicatedKey` | `CodeAlreadyExists` |
| `gorm.ErrForeignKeyViolated` | `CodeFailedPrecondition` |
| `gorm.ErrInvalidData` | `CodeInvalidArgument` |
| `gorm.ErrPrimaryKeyRequired` | `CodeInvalidArgument` |
| `gorm.ErrModelValueRequired` | `CodeInvalidArgument` |
| Postgres `40001` / `40P01`, SQLite BUSY/LOCKED | `CodeUnavailable` (also retryable) |
| Postgres `57P01` / connection refused / I/O error | `CodeUnavailable` |
| Disk full / data corruption indicators | `CodeDataLoss` |
| Already a `*errors.Error` | Preserve code, wrap under `op` |
| Any other | `CodeInternal` |

No new error codes need to be added to `internal/errors` — existing codes cover all cases.

---

## `oplog.go`

`OplogEntry` defines all its fields explicitly — no base model embedding.

```go
package db

// OplogMessage is attached to a write operation via WithOplogMessage.
// The DB layer generates an OplogEntry in the same transaction.
type OplogMessage struct {
    Op       core.WriteOp      // OpCreate, OpUpdate, or OpDelete
    TypeName string            // model type name, e.g. "key.Key"
    Wrapper  string            // overrides DB-level wrapper name if non-empty
    Metadata map[string]string // arbitrary call-site context (actor, request ID, etc.)
}

// OplogEntry is the immutable GORM model persisted to oplog_entries.
// All fields are defined explicitly; no base model is embedded.
type OplogEntry struct {
    // PublicId is the primary key: a ULID generated by the DB layer at write time
    // using core.NewID("opl_").
    PublicId   string    `gorm:"primaryKey;not null;type:text"     json:"public_id"`

    // CreateTime is set once on INSERT. The "<-:create" tag prevents GORM from
    // overwriting it on any subsequent UPDATE of this row.
    CreateTime time.Time `gorm:"not null;<-:create;autoCreateTime" json:"create_time"`

    // UpdateTime is refreshed automatically on every UPDATE via autoUpdateTime.
    // In practice OplogEntry rows are never updated (append-only), but the field
    // is kept for schema consistency.
    UpdateTime time.Time `gorm:"not null;autoUpdateTime"           json:"update_time"`

    Op         string    `gorm:"not null;type:text"` // "create" | "update" | "delete"
    TypeName   string    `gorm:"not null;type:text"`
    Wrapper    string    `gorm:"not null;type:text"`
    Metadata   string    `gorm:"type:text"`          // JSON-encoded Metadata map

    // HMAC is the hex-encoded HMAC-SHA256 over the canonical message:
    //   "<op>|<type_name>|<wrapper>|<metadata_json>|<public_id>|<create_time_unix_nano>"
    HMAC       string    `gorm:"not null;type:text"`
}

func (OplogEntry) TableName() string { return "oplog_entries" }

// VerifyOplogEntry recomputes the HMAC using key and compares it with entry.HMAC
// via constant-time comparison (hmac.Equal).
// Returns nil if authentic.
// Returns CodeDataLoss if the HMAC does not match.
// Returns CodeInvalidArgument if entry or key is nil/empty.
//
//   const op errors.Op = "db.VerifyOplogEntry"
func VerifyOplogEntry(ctx context.Context, entry *OplogEntry, key []byte) error

// computeHMAC computes HMAC-SHA256 over the canonical message and returns hex encoding.
func computeHMAC(key []byte, e *OplogEntry) string

// writeOplogEntry inserts an OplogEntry using gdb (which may be transaction-scoped).
// It serializes msg.Metadata to JSON, generates a PublicId, signs the entry, and inserts.
//
//   const op errors.Op = "db.writeOplogEntry"
func writeOplogEntry(ctx context.Context, gdb *gorm.DB, opts options, msg *OplogMessage, resourceID string) error
```

Oplog atomicity: when `Create`/`Update`/`Delete` runs inside `DoTx`, the `*gorm.DB` passed to
`writeOplogEntry` is the transaction-scoped one, so the oplog INSERT is part of the same
transaction. Outside a transaction, the INSERT is an implicit single-statement transaction.

---

## `migrate.go`

```go
package db

// Migration represents a single versioned schema migration.
type Migration struct {
    // ID must be globally unique and sort-stable.
    // Recommended format: "20260101120000_create_keys_table"
    ID       string
    Migrate  func(tx *gorm.DB) error  // forward migration
    Rollback func(tx *gorm.DB) error  // reverse migration; nil if irreversible
}

// Migrator runs versioned migrations against a *gorm.DB.
// Obtain via DB.Migrator(). Call Register then Migrate.
type Migrator struct {
    gdb        *gorm.DB
    migrations []*Migration
}

// Register adds migrations (may be called multiple times). Returns receiver for chaining.
func (m *Migrator) Register(migrations ...Migration) *Migrator

// Migrate runs all pending migrations in ID order.
// Applied IDs are tracked in a "migrations" table by gormigrate. Idempotent.
//
//   const op errors.Op = "db.(*Migrator).Migrate"
func (m *Migrator) Migrate(ctx context.Context) error

// RollbackLast rolls back the last applied migration.
//
//   const op errors.Op = "db.(*Migrator).RollbackLast"
func (m *Migrator) RollbackLast(ctx context.Context) error

// RollbackTo rolls back all migrations applied after (and including) migrationID.
//
//   const op errors.Op = "db.(*Migrator).RollbackTo"
func (m *Migrator) RollbackTo(ctx context.Context, migrationID string) error
```

Migration definitions live in `internal/db/migrations/` (a separate package with `[]*db.Migration`
slices) imported by the binary layer. This keeps migration SQL out of the `db` package itself.

---

## `circuit_breaker.go`

```go
package db

// CircuitBreaker wraps database operations with circuit-breaker semantics.
// When the circuit is open, Execute returns CodeUnavailable without calling fn.
type CircuitBreaker interface {
    Execute(ctx context.Context, fn func() error) error
    State() CircuitState
}

// CircuitState is the observable state of a CircuitBreaker.
type CircuitState int

const (
    CircuitClosed   CircuitState = iota // healthy; calls pass through
    CircuitHalfOpen                     // testing recovery
    CircuitOpen                         // tripped; all calls rejected immediately
)
```

`sony/gobreaker` satisfies this interface with a thin adapter struct.

---

## `generics.go`

```go
package db

// LookupBy fetches a single record by primary key into a typed result.
// Returns (nil, CodeNotFound) if no row matches.
func LookupBy[T any](ctx context.Context, r Reader, id string, opt ...Option) (*T, error)

// SearchWhere fetches all records matching where/args into a typed slice.
// Returns an empty slice (not CodeNotFound) when nothing matches.
func SearchWhere[T any](ctx context.Context, r Reader, where string, args []any, opt ...Option) ([]*T, error)

// Create inserts value, running VetForWrite and configured hooks first.
func Create[T any](ctx context.Context, w Writer, value *T, opt ...Option) error

// Update saves value with hooks applied.
func Update[T any](ctx context.Context, w Writer, value *T, opt ...Option) error

// Delete removes value by primary key.
func Delete[T any](ctx context.Context, w Writer, value *T, opt ...Option) error

// DeleteWhere removes all records of type T matching where/args.
func DeleteWhere[T any](ctx context.Context, w Writer, where string, args []any, opt ...Option) error
```

Each function allocates `var zero T`, passes `&zero` as `any` to the underlying interface method,
then returns `&zero` as `*T`. Type safety is enforced at the generic instantiation site.

---

## `logger.go`

```go
package db

func newGORMLogger(slowThreshold time.Duration) gormlogger.Interface

type gormLogger struct {
    slowThreshold time.Duration
    level         gormlogger.LogLevel
}

func (l *gormLogger) LogMode(level gormlogger.LogLevel) gormlogger.Interface
func (l *gormLogger) Info(ctx context.Context, msg string, data ...any)
func (l *gormLogger) Warn(ctx context.Context, msg string, data ...any)
func (l *gormLogger) Error(ctx context.Context, msg string, data ...any)
func (l *gormLogger) Trace(ctx context.Context, begin time.Time,
    fc func() (sql string, rowsAffected int64), err error)
```

`Trace` computes `elapsed = time.Since(begin)`:
- `elapsed > slowThreshold` → `slog.WarnContext(ctx, "slow query", "sql", sql, "elapsed_ms", ...)`
- `err != nil` → `slog.ErrorContext(ctx, "query error", "sql", sql, "error", err)`
- otherwise → `slog.DebugContext(ctx, "query", "sql", sql, "rows", rowsAffected)`

---

## `doc.go`

```go
// Package db is the database abstraction layer for citius-server.
//
// It wraps GORM and exposes Reader, Writer, and ReadWriter interfaces
// that repositories depend on instead of *gorm.DB directly.
//
// # Types
//
//   DB           — plain GORM wrapper; no mutex; use directly in tests or
//                  single-server deployments.
//   SwapSafeDB   — embeds *DB and adds a mutex; use in production services
//                  that need zero-downtime connection replacement (Swap).
//
// # Quick start
//
//   raw, err := db.New(ctx, postgres.Open(dsn), db.WithOplogKey(hmacKey))
//   if err != nil { ... }
//   prod := db.NewSwapSafe(raw)
//   defer prod.Close()
//
//   // In a repository (depends on Reader/Writer, not *DB):
//   key, err := db.LookupBy[storedKey](ctx, r, id)
//
//   // Transaction:
//   err = prod.DoTx(ctx, func(ctx context.Context, r db.Reader, w db.Writer) error {
//       return db.Create(ctx, w, &myModel)
//   })
//
// # Import policy
//
//   internal/db imports: internal/core, internal/errors, stdlib, gorm.io/*,
//                        github.com/go-gormigrate/gormigrate/v2
//   internal/db MUST NOT import: internal/key, internal/policy, internal/provider,
//                                internal/service, internal/app, internal/template,
//                                internal/storage
package db
```

---

## Op Constant Reference

```go
// db.go
const op errors.Op = "db.New"
const op errors.Op = "db.(*DB).Escape"
const op errors.Op = "db.(*DB).Ping"
const op errors.Op = "db.(*DB).Close"
const op errors.Op = "db.(*DB).LookupById"
const op errors.Op = "db.(*DB).SearchWhere"
const op errors.Op = "db.(*DB).Create"
const op errors.Op = "db.(*DB).Update"
const op errors.Op = "db.(*DB).Delete"
const op errors.Op = "db.(*DB).DeleteWhere"
const op errors.Op = "db.(*DB).DoTx"

// swap_safe_db.go
const op errors.Op = "db.NewSwapSafe"
const op errors.Op = "db.(*SwapSafeDB).Swap"
const op errors.Op = "db.(*SwapSafeDB).Escape"

// tx.go (unexported helpers, but still declare op)
const op errors.Op = "db.runInTx"

// oplog.go
const op errors.Op = "db.VerifyOplogEntry"
const op errors.Op = "db.writeOplogEntry"

// migrate.go
const op errors.Op = "db.(*Migrator).Migrate"
const op errors.Op = "db.(*Migrator).RollbackLast"
const op errors.Op = "db.(*Migrator).RollbackTo"
```

---

## Dependencies to Add to `go.mod`

```
gorm.io/gorm                            v1.x.x
gorm.io/plugin/dbresolver               v1.x.x
github.com/go-gormigrate/gormigrate/v2  v2.x.x
```

Driver packages (`gorm.io/driver/postgres`, `gorm.io/driver/sqlite`, etc.) are added at the
binary layer only — `internal/db` accepts a `gorm.Dialector` and is driver-agnostic.

---

## Critical Files to Create

```
/Users/grm/citius/citius-server/internal/db/doc.go
/Users/grm/citius/citius-server/internal/db/interfaces.go
/Users/grm/citius/citius-server/internal/db/db.go
/Users/grm/citius/citius-server/internal/db/swap_safe_db.go
/Users/grm/citius/citius-server/internal/db/options.go
/Users/grm/citius/citius-server/internal/db/errors.go
/Users/grm/citius/citius-server/internal/db/tx.go
/Users/grm/citius/citius-server/internal/db/oplog.go
/Users/grm/citius/citius-server/internal/db/migrate.go
/Users/grm/citius/citius-server/internal/db/circuit_breaker.go
/Users/grm/citius/citius-server/internal/db/generics.go
/Users/grm/citius/citius-server/internal/db/logger.go
/Users/grm/citius/citius-server/internal/db/migrations/  (sub-package for migration definitions)
```

## Files to Modify

```
/Users/grm/citius/citius-server/go.mod   — add gorm.io/gorm, gorm.io/plugin/dbresolver, gormigrate
```

---

## Verification Plan

1. **Compile check**: `go build ./internal/db/...` — no domain imports; no models.go
2. **Interface assertions**:
   - `var _ db.ReadWriter = (*db.DB)(nil)` compiles
   - `var _ db.ReadWriter = (*db.SwapSafeDB)(nil)` compiles
3. **Unit tests** (`internal/db/db_test.go`, SQLite in-memory dialect):
   - `Create` → `LookupById` round-trip
   - `WithBeforeWrite` hook aborts write on returned error
   - `WithAfterWrite` hook is called only after successful write
   - `Update` with `WithWhereClause("version = ?", staleVersion)` returns `CodeNotFound` when no rows match
   - `DoTx`: handler's txWriter accumulates error → rollback; successful handler → commit
   - `DoTx`: retry on injected retryable error; exhaustion returns `CodeUnavailable`
   - `SwapSafeDB.Swap` replaces connection without data race (`go test -race`)
   - `Escape` on `SwapSafeDB` holds read lock (verified by concurrent `Swap`)
   - `VerifyOplogEntry` accepts valid HMAC, rejects tampered entry with `CodeDataLoss`
   - `wrapError` maps each GORM sentinel to the correct domain code
4. **Migration test**: `Migrator.Migrate` is idempotent (calling twice applies each exactly once)
5. **Mock test**: a `gomock`-generated `ReadWriter` mock passed to a repository confirms the
   repository never type-asserts to `*gorm.DB` or `*db.DB`