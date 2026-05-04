# `internal/db` — Test Case Specification

This document enumerates every planned test case for the `internal/db` package.
Tests live in `internal/db/*_test.go` files and use an SQLite file-based database
whose files are placed under `internal/db/testdb/`.

---

## Table of Contents

1. [Test helpers (`testhelper_test.go`)](#1-test-helpers)
2. [`DB` — construction and lifecycle (`db_test.go`)](#2-db--construction-and-lifecycle)
3. [`DB.LookupById` / `DB.SearchWhere`](#3-dblookupbyid--dbsearchwhere)
4. [`DB.Create`](#4-dbcreate)
5. [`DB.Update`](#5-dbupdate)
6. [`DB.Delete`](#6-dbdelete)
7. [`DB.DeleteWhere`](#7-dbdeletewhere)
8. [`DB.DoTx` and transactions](#8-dbdotx-and-transactions)
9. [`SwapSafeDB`](#9-swapsafedb)
10. [Generic helpers (`generics_test.go`)](#10-generic-helpers)
11. [`wrapError` / `isRetryable` (`errors_test.go`)](#11-wraperror--isretryable)
12. [`Backoff` implementations (`tx_test.go`)](#12-backoff-implementations)
13. [`Migrator` (`migrate_test.go`)](#13-migrator)
14. [`OplogEntry` / `VerifyOplogEntry` (`oplog_test.go`)](#14-oplogentry--verifyoplogentry)
15. [`gormLogger` (`logger_test.go`)](#15-gormlogger)
16. [`CircuitBreaker` integration (`circuit_breaker_test.go`)](#16-circuitbreaker-integration)

---

## 1. Test Helpers

**File:** `testhelper_test.go`  
**Package:** `db_test`

These are not test cases themselves but setup/teardown primitives used across all test files.

| Helper | What it provides |
|--------|-----------------|
| `setupDB(t)` | Opens a `*db.DB` backed by a per-test SQLite file in `testdb/<TestName>.db`; auto-migrates `users` and `roles` tables; registers `t.Cleanup` to close the DB and delete the file. |
| `mustCreateUser(t, w, u)` | Inserts a `User` row via `db.Create`; fails the test immediately on error. |
| `mustCreateRole(t, w, r)` | Inserts a `Role` row via `db.Create`; fails the test immediately on error. |
| `newUser(name)` | Returns a `User` with a freshly generated ULID primary key and the given name. |
| `newRole(name)` | Returns a `Role` with a freshly generated ULID primary key and the given name. |

---

## 2. `DB` — Construction and Lifecycle

**File:** `db_test.go`

### `TestNew_Success`
Opens a `*DB` with the SQLite dialector and no extra options.  
Checks: no error, returned pointer is non-nil.

### `TestNew_WithOptions`
Opens a `*DB` passing `WithSlowQueryThreshold`, `WithMaxOpenConns`, `WithMaxIdleConns`,
`WithConnMaxLifetime`.  
Checks: no error; verifies the options survive into the resolved `options` struct (via a
white-box field read or a subsequent `Ping`).

### `TestNew_PingCalledOnOpen`
Opens a `*DB` against a valid SQLite path.  
Checks: `Ping` returns nil immediately after `New`, confirming the connection is live.

### `TestDB_Ping_Healthy`
Calls `Ping` on an open `*DB`.  
Checks: returns nil.

### `TestDB_Close_ReleasesConnections`
Calls `Close` on an open `*DB`.  
Checks: no error; a subsequent `Ping` returns a non-nil error.

### `TestDB_Escape_CallsFn`
Calls `Escape` with a function that increments a local counter.  
Checks: fn is called exactly once; the `*gorm.DB` argument is non-nil.

### `TestDB_Escape_PropagatesError`
Calls `Escape` with a function that returns a sentinel error.  
Checks: `Escape` returns that error (wrapped).

### `TestDB_Migrator_ReturnsNonNil`
Calls `DB.Migrator()`.  
Checks: returned `*Migrator` is non-nil.

---

## 3. `DB.LookupById` / `DB.SearchWhere`

**File:** `db_test.go`

### `TestLookupById_Found`
Inserts a `User`, then calls `LookupById` with its ID.  
Checks: no error; returned struct matches the inserted data.

### `TestLookupById_NotFound`
Calls `LookupById` with a random ID that does not exist.  
Checks: error code is `CodeNotFound`.

### `TestLookupById_WithWhereClause_Match`
Inserts a `User`, calls `LookupById` with a correct ID and
`WithWhereClause("name = ?", correctName)`.  
Checks: no error; record is returned.

### `TestLookupById_WithWhereClause_Mismatch`
Inserts a `User`, calls `LookupById` with a correct ID and
`WithWhereClause("name = ?", wrongName)`.  
Checks: error code is `CodeNotFound` because the where clause excludes the row.

### `TestSearchWhere_ReturnsMatching`
Inserts three `User` rows with two distinct names. Calls `SearchWhere` filtering on one name.  
Checks: no error; exactly two rows are returned with the expected names.

### `TestSearchWhere_EmptyResult`
Calls `SearchWhere` with a where clause that matches nothing.  
Checks: no error; returned slice is empty (not a `CodeNotFound` error).

### `TestSearchWhere_ReturnsAll_NoFilter`
Inserts three `User` rows. Calls `SearchWhere("1 = 1", nil)`.  
Checks: no error; three rows are returned.

---

## 4. `DB.Create`

**File:** `db_test.go`

### `TestCreate_InsertsRow`
Calls `Create` with a new `User`.  
Checks: no error; a subsequent `LookupById` finds the row with matching fields.

### `TestCreate_DuplicatePrimaryKey_AlreadyExists`
Creates the same `User` twice (same primary key).  
Checks: second call returns an error with code `CodeAlreadyExists`.

### `TestCreate_WithBeforeWrite_AbortOnError`
Passes `WithBeforeWrite` returning a sentinel error.  
Checks: `Create` returns the sentinel error; no row is inserted (verified by `LookupById`
returning `CodeNotFound`).

### `TestCreate_WithBeforeWrite_CalledOnSuccess`
Passes `WithBeforeWrite` that records a call.  
Checks: `Create` succeeds; the hook was called exactly once with the model value.

### `TestCreate_WithAfterWrite_CalledOnSuccess`
Passes `WithAfterWrite` that records a call.  
Checks: `Create` succeeds; the hook was called exactly once.

### `TestCreate_WithAfterWrite_NotCalledOnError`
Passes `WithBeforeWrite` returning an error AND `WithAfterWrite` recording a call.  
Checks: `Create` fails; `WithAfterWrite` hook was NOT called.

### `TestCreate_WithSkipVetForWrite`
Creates a model that implements `core.VetForWriter` and returns an error from it.  
Checks: without `WithSkipVetForWrite` the create fails; with `WithSkipVetForWrite` it succeeds.

### `TestCreate_VetForWrite_CalledAndRejectsInvalid`
Creates a model whose `VetForWrite` returns an error for `core.OpCreate`.  
Checks: `Create` returns an error with code `CodeInvalidArgument`; no row is inserted.

### `TestCreate_WithOplogMessage_WritesOplogEntry`
Calls `Create` with `WithOplogMessage(...)` and an oplog key set on the DB.  
Checks: no error; an `oplog_entries` row exists whose `op` field is `"create"` and whose
HMAC is valid (call `VerifyOplogEntry`).

### `TestCreate_WithTableName_OverridesTable`
Passes `WithTableName("alt_users")` to `Create`.  
Checks: the row lands in `alt_users` (requires that table to be pre-created in the test).

---

## 5. `DB.Update`

**File:** `db_test.go`

### `TestUpdate_ModifiesRow`
Inserts a `User`, changes its `Name`, calls `Update`.  
Checks: no error; `LookupById` returns the new name.

### `TestUpdate_NotFound`
Calls `Update` for a `User` with a non-existent primary key.  
Checks: error code is `CodeNotFound`.

### `TestUpdate_WithColumns_RestrictsUpdate`
Inserts a `User` with `Name = "Alice"` and `Email = "a@x.com"`. Calls `Update` with
`WithColumns("name")` setting `Name = "Bob"` and `Email = "b@x.com"`.  
Checks: name changed to `"Bob"`; email remains `"a@x.com"`.

### `TestUpdate_WithWhereClause_MatchingVersion`
Inserts a `User` with `Version = 1`. Calls `Update` with
`WithWhereClause("version = ?", 1)` and `Version = 2`.  
Checks: no error; row now has `Version = 2`.

### `TestUpdate_WithWhereClause_StaleVersion`
Same as above but passes `WithWhereClause("version = ?", 99)` (stale).  
Checks: error code is `CodeNotFound` because no rows are affected.

### `TestUpdate_WithBeforeWrite_AbortOnError`
Passes `WithBeforeWrite` returning an error.  
Checks: `Update` fails; row is unchanged in DB.

### `TestUpdate_WithAfterWrite_CalledOnSuccess`
Passes `WithAfterWrite` that records a call.  
Checks: `Update` succeeds; hook was called exactly once.

### `TestUpdate_WithOplogMessage_WritesOplogEntry`
Calls `Update` with `WithOplogMessage(...)`.  
Checks: an `oplog_entries` row with `op = "update"` exists and has a valid HMAC.

---

## 6. `DB.Delete`

**File:** `db_test.go`

### `TestDelete_RemovesRow`
Inserts a `User`, calls `Delete`.  
Checks: no error; `LookupById` returns `CodeNotFound`.

### `TestDelete_NotFound`
Calls `Delete` for a `User` with a non-existent primary key.  
Checks: error code is `CodeNotFound`.

### `TestDelete_WithBeforeWrite_AbortOnError`
Passes `WithBeforeWrite` returning an error.  
Checks: `Delete` fails; row still exists in DB.

### `TestDelete_WithAfterWrite_CalledOnSuccess`
Passes `WithAfterWrite` that records a call.  
Checks: `Delete` succeeds; hook was called exactly once.

### `TestDelete_WithOplogMessage_WritesOplogEntry`
Calls `Delete` with `WithOplogMessage(...)`.  
Checks: an `oplog_entries` row with `op = "delete"` exists and has a valid HMAC.

---

## 7. `DB.DeleteWhere`

**File:** `db_test.go`

### `TestDeleteWhere_RemovesMatchingRows`
Inserts three `Role` rows with two distinct `Name` values. Calls `DeleteWhere` filtering
on one name.  
Checks: no error; the matching rows are gone; the non-matching row still exists.

### `TestDeleteWhere_NoMatchIsNotError`
Calls `DeleteWhere` with a clause that matches nothing.  
Checks: no error (zero rows deleted is not an error).

### `TestDeleteWhere_DoesNotInvokeHooks`
Passes `WithBeforeWrite` and `WithAfterWrite` hooks to `DeleteWhere`.  
Checks: neither hook is called (hooks are for single-row writes only).

---

## 8. `DB.DoTx` and Transactions

**File:** `db_test.go`

### `TestDoTx_Commit`
Calls `DoTx` with a handler that creates a `User`.  
Checks: no error; the `User` is visible outside the transaction.

### `TestDoTx_Rollback_HandlerError`
Calls `DoTx` with a handler that creates a `User` then returns a sentinel error.  
Checks: `DoTx` returns the error; the `User` is NOT visible outside (rollback occurred).

### `TestDoTx_MultipleWrites_Atomic`
Calls `DoTx` with a handler that creates a `User` and a `Role`.  
Checks: both rows are visible after commit; if the handler returns an error after the
first write, neither row is visible.

### `TestDoTx_HandlerReceivesTransactionalReaderWriter`
Inside a `DoTx` handler, reads a row written in the same transaction via the handler's
`Reader`.  
Checks: the uncommitted row is visible to reads within the same transaction.

### `TestDoTx_RetryOnRetryableError`
Injects a retryable error (simulated serialization failure) for the first N attempts,
then succeeds.  
Checks: `DoTx` retries and ultimately succeeds; commit count equals expected retries + 1.

### `TestDoTx_ExhaustsRetryLimit`
Injects a retryable error on every attempt with `WithRetryLimit(2)`.  
Checks: `DoTx` returns an error with code `CodeUnavailable`; the handler was called
exactly 3 times (initial + 2 retries).

### `TestDoTx_ContextCancelledDuringRetry`
Cancels the context between retry attempts.  
Checks: `DoTx` returns an error with code `CodeUnavailable`; no further attempts occur
after cancellation.

### `TestDoTx_WithBackoff_ConstBackoff`
Uses `WithRetryLimit(1)` and `WithBackoff(ConstBackoff{Wait: 1*time.Millisecond})` with
a one-shot retryable error.  
Checks: `DoTx` succeeds; elapsed time is ≥ 1ms (backoff was applied).

### `TestDoTx_WithBackoff_ExpBackoff`
Uses `WithRetryLimit(2)` and `WithBackoff(ExpBackoff{Base: 1*time.Millisecond, Cap: 50*time.Millisecond})`.  
Checks: `DoTx` succeeds eventually; the delay increases between attempts.

---

## 9. `SwapSafeDB`

**File:** `swap_safe_db_test.go`

### `TestNewSwapSafe_WrapsDB`
Calls `NewSwapSafe(db)`.  
Checks: returned pointer is non-nil; implements `ReadWriter`.

### `TestSwapSafeDB_Swap_ReplacesConnection`
Opens two `*DB` instances (`db1`, `db2`) against different SQLite files each with a
distinct schema/seed. Wraps `db1` in `SwapSafeDB`, calls `Swap(ctx, db2.gdb)`.  
Checks: subsequent `LookupById` calls resolve against `db2`.

### `TestSwapSafeDB_Swap_NilNewDB_Error`
Calls `Swap(ctx, nil)`.  
Checks: returns error with code `CodeInvalidArgument`.

### `TestSwapSafeDB_Swap_ClosesOldConnection`
After a successful `Swap`, calls the old connection's `Ping`.  
Checks: the old connection is closed.

### `TestSwapSafeDB_Swap_BlocksUntilInFlightComplete`
Starts a long-running read inside a goroutine. Concurrently calls `Swap`.  
Checks: `Swap` does not complete until the read goroutine releases its read lock
(verified with timing or a channel handshake). No data race (`-race` flag).

### `TestSwapSafeDB_ConcurrentReads_NoRace`
Launches 50 goroutines all calling `LookupById` concurrently on a `SwapSafeDB`.  
Checks: all reads succeed without a data race (`go test -race`).

### `TestSwapSafeDB_Escape_HoldsReadLock`
Calls `Escape` on a `SwapSafeDB` while concurrently calling `Swap`.  
Checks: `Swap` waits for `Escape`'s fn to finish; no data race.

### `TestSwapSafeDB_DelegatesAllMethods`
Exercises `LookupById`, `SearchWhere`, `Create`, `Update`, `Delete`, `DeleteWhere`,
`DoTx` via the `SwapSafeDB` wrapper.  
Checks: each method produces identical semantics to calling the underlying `*DB` directly.

---

## 10. Generic Helpers

**File:** `generics_test.go`

### `TestLookupBy_TypedResult`
Calls `db.LookupBy[User](ctx, r, id)`.  
Checks: no error; result type is `*User`; fields match the inserted row.

### `TestLookupBy_NotFound`
Calls `db.LookupBy[User](ctx, r, unknownID)`.  
Checks: returns `(nil, err)` with code `CodeNotFound`.

### `TestSearchWhere_TypedSlice`
Calls `db.SearchWhere[User](ctx, r, "name = ?", []any{"Alice"})`.  
Checks: returns `[]*User`; all elements have the expected name.

### `TestSearchWhere_EmptySlice`
Calls `db.SearchWhere[User](ctx, r, "name = ?", []any{"NoSuchName"})`.  
Checks: returns empty `[]*User`, not an error.

### `TestCreate_Generic`
Calls `db.Create[User](ctx, w, &user)`.  
Checks: no error; `LookupBy` finds the row.

### `TestUpdate_Generic`
Calls `db.Update[User](ctx, w, &updatedUser)`.  
Checks: no error; `LookupBy` returns the updated fields.

### `TestDelete_Generic`
Calls `db.Delete[User](ctx, w, &user)`.  
Checks: no error; `LookupBy` returns `CodeNotFound`.

### `TestDeleteWhere_Generic`
Calls `db.DeleteWhere[User](ctx, w, "name = ?", []any{"Alice"})`.  
Checks: matching rows deleted; non-matching rows untouched.

---

## 11. `wrapError` / `isRetryable`

**File:** `errors_test.go`

### `TestWrapError_RecordNotFound`
Passes `gorm.ErrRecordNotFound` to `wrapError`.  
Checks: result is a domain error with code `CodeNotFound`.

### `TestWrapError_DuplicatedKey`
Passes `gorm.ErrDuplicatedKey` to `wrapError`.  
Checks: code is `CodeAlreadyExists`.

### `TestWrapError_ForeignKeyViolated`
Passes `gorm.ErrForeignKeyViolated` to `wrapError`.  
Checks: code is `CodeFailedPrecondition`.

### `TestWrapError_InvalidData`
Passes `gorm.ErrInvalidData` to `wrapError`.  
Checks: code is `CodeInvalidArgument`.

### `TestWrapError_PrimaryKeyRequired`
Passes `gorm.ErrPrimaryKeyRequired` to `wrapError`.  
Checks: code is `CodeInvalidArgument`.

### `TestWrapError_PreservesExistingDomainError`
Passes a `*errors.Error` with code `CodePermissionDenied` to `wrapError`.  
Checks: returned error still has code `CodePermissionDenied` (code is not overwritten);
the `Op` chain is extended.

### `TestWrapError_UnknownError_CodeInternal`
Passes `errors.New("some random error")` to `wrapError`.  
Checks: code is `CodeInternal`.

### `TestIsRetryable_PostgresSerializationFailure`
Wraps a fake Postgres error with SQLSTATE `40001`.  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_PostgresDeadlock`
Wraps a fake Postgres error with SQLSTATE `40P01`.  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_SQLiteBusy`
Wraps a SQLite error with numeric code `5` (SQLITE_BUSY).  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_SQLiteLocked`
Wraps a SQLite error with numeric code `6` (SQLITE_LOCKED).  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_NonRetryable`
Passes `gorm.ErrRecordNotFound` to `isRetryable`.  
Checks: returns `false`.

---

## 12. `Backoff` Implementations

**File:** `tx_test.go`

### `TestConstBackoff_AlwaysReturnsSameDelay`
Calls `ConstBackoff{Wait: 50*time.Millisecond}.Next(attempt)` for attempts 0, 1, 5, 100.  
Checks: every call returns exactly `50ms`.

### `TestExpBackoff_IncreasesWithAttempt`
Calls `ExpBackoff{Base: 10*time.Millisecond, Cap: 500*time.Millisecond}.Next(attempt)`
for attempts 0 through 10.  
Checks: the ceiling is non-decreasing; no value exceeds `Cap`; all values are ≥ 0.

### `TestExpBackoff_NeverExceedsCap`
Calls `ExpBackoff{Base: 100*time.Millisecond, Cap: 200*time.Millisecond}.Next(attempt)`
for a large attempt (e.g. 100).  
Checks: returned duration is ≤ `200ms`.

### `TestExpBackoff_ZeroBaseDefaultsTo20ms`
Constructs `ExpBackoff{}` (zero value).  
Checks: `Next(0)` returns a duration in `[0, 1s)` — confirming the 20ms base default
kicks in and does not panic.

---

## 13. `Migrator`

**File:** `migrate_test.go`

### `TestMigrator_Register_AccumulatesMigrations`
Calls `Register` twice, each with one migration.  
Checks: the internal `migrations` slice has length 2.

### `TestMigrator_Migrate_AppliesAll`
Registers two migrations (each creates a distinct table).  
Calls `Migrate`.  
Checks: no error; both tables exist in the database.

### `TestMigrator_Migrate_Idempotent`
Calls `Migrate` twice with the same migrations.  
Checks: second call returns no error; tables have not been re-created or duplicated.

### `TestMigrator_Migrate_AppliesInIDOrder`
Registers migrations in reverse order (ID `"B"` before `"A"`).  
Checks: they are applied in ascending ID order (verified by which table appears first
or by a side-effect counter).

### `TestMigrator_RollbackLast_RevertsMostRecent`
Applies two migrations (`"A"` and `"B"`). Calls `RollbackLast`.  
Checks: no error; migration `"B"`'s table no longer exists; `"A"`'s table still exists.

### `TestMigrator_RollbackLast_NilRollback_Error`
Applies a migration whose `Rollback` field is nil. Calls `RollbackLast`.  
Checks: returns an error (irreversible migration cannot be rolled back).

### `TestMigrator_RollbackTo_RevertsRange`
Applies three migrations (`"A"`, `"B"`, `"C"`). Calls `RollbackTo("B")`.  
Checks: both `"B"` and `"C"` are reverted; `"A"` remains applied.

---

## 14. `OplogEntry` / `VerifyOplogEntry`

**File:** `oplog_test.go`

### `TestVerifyOplogEntry_ValidHMAC`
Computes a valid `OplogEntry` (via `computeHMAC` or a write path), then calls
`VerifyOplogEntry` with the correct key.  
Checks: returns nil.

### `TestVerifyOplogEntry_TamperedOp`
Alters `entry.Op` after creation and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_TamperedMetadata`
Alters `entry.Metadata` after creation and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_TamperedHMAC`
Overwrites `entry.HMAC` with a random string and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_WrongKey`
Calls `VerifyOplogEntry` with a key different from the one used to sign.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_NilEntry`
Calls `VerifyOplogEntry(ctx, nil, key)`.  
Checks: returns error with code `CodeInvalidArgument`.

### `TestVerifyOplogEntry_EmptyKey`
Calls `VerifyOplogEntry(ctx, entry, nil)`.  
Checks: returns error with code `CodeInvalidArgument`.

### `TestWriteOplogEntry_InsertsRow`
Calls the write path (`Create` with `WithOplogMessage`) and queries `oplog_entries` directly.  
Checks: exactly one row exists; `op`, `type_name`, `wrapper`, and `metadata` match the
`OplogMessage`; `public_id` starts with `"opl_"`; `HMAC` is non-empty.

### `TestWriteOplogEntry_AtomicWithParentWrite_Rollback`
Calls `DoTx` with a handler that creates a `User` with `WithOplogMessage`, then returns
an error.  
Checks: neither the `User` row nor the `oplog_entries` row is present after rollback.

---

## 15. `gormLogger`

**File:** `logger_test.go`

### `TestGORMLogger_LogMode_ReturnsNewLogger`
Calls `LogMode(gormlogger.Info)` on a `gormLogger`.  
Checks: returns a non-nil `gormlogger.Interface`; the original logger's level is unchanged.

### `TestGORMLogger_Info_DoesNotPanic`
Calls `Info(ctx, "test message", "key", "val")`.  
Checks: does not panic; (slog output captured via a test handler if desired).

### `TestGORMLogger_Warn_DoesNotPanic`
Calls `Warn(ctx, "test message")`.  
Checks: does not panic.

### `TestGORMLogger_Error_DoesNotPanic`
Calls `Error(ctx, "test error message")`.  
Checks: does not panic.

### `TestGORMLogger_Trace_SlowQuery_LogsWarn`
Calls `Trace` with `fc` returning an elapsed duration exceeding `slowThreshold`.  
Checks: the slog test handler captures exactly one `Warn`-level record with the `"slow query"` message.

### `TestGORMLogger_Trace_QueryError_LogsError`
Calls `Trace` with `fc` returning a non-nil error.  
Checks: the slog test handler captures exactly one `Error`-level record with the `"query error"` message.

### `TestGORMLogger_Trace_NormalQuery_LogsDebug`
Calls `Trace` with a fast query and no error.  
Checks: the slog test handler captures exactly one `Debug`-level record with the `"query"` message.

---

## 16. `CircuitBreaker` Integration

**File:** `circuit_breaker_test.go`

These tests use a simple stub implementation of `CircuitBreaker` — no external library.

### `TestCircuitBreaker_ClosedState_PassesThrough`
Configures `WithCircuitBreaker` with a stub in `CircuitClosed` state.  
Calls `DB.Create`.  
Checks: `fn` is invoked; the circuit breaker's `Execute` was called once.

### `TestCircuitBreaker_OpenState_ReturnsUnavailable`
Configures `WithCircuitBreaker` with a stub in `CircuitOpen` state (Execute always returns
a `CodeUnavailable` error without calling `fn`).  
Calls `DB.Create`.  
Checks: returns error with code `CodeUnavailable`; the actual INSERT is never executed
(verified by checking the row does not exist).

### `TestCircuitBreaker_State_Observable`
Calls `State()` on the stub in `CircuitClosed`, `CircuitHalfOpen`, and `CircuitOpen` states.  
Checks: `State()` returns the expected `CircuitState` constant in each case.
