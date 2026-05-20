# `internal/db` — Test Case Specification

This document enumerates every planned test case for the `internal/db` package.
Tests live in `internal/db/*_test.go` files and use an SQLite file-based database
whose files are placed under `internal/db/testdb/`.

---

## Table of Contents

1. [Test helpers (`testhelper_test.go`)](#1-test-helpers)
2. [`DB` — construction and lifecycle (`db_test.go`)](#2-db--construction-and-lifecycle)
3. [`DB.LookupByID` / `DB.SearchWhere`](#3-dblookupbyid--dbsearchwhere)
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
**Package:** `db`

These are not test cases themselves but setup/teardown primitives used across all test files.

| Helper | What it provides |
|--------|-----------------|
| `setupDB(t, opt...)` | Opens a `*DB` backed by a per-test SQLite file in `testdb/<TestName>.db`; auto-migrates `users`, `roles`, and `oplog_entries` tables; registers `t.Cleanup` to close the DB and delete the file. |
| `setupSwapSafeDB(t, opt...)` | Like `setupDB` but wraps the result in a `*SwapSafeDB`. |
| `openRawGORM(t, label)` | Opens a bare `*gorm.DB` against a second SQLite file; used by `SwapSafeDB` tests. |
| `mustCreateUser(t, w, u)` | Inserts a `User` row via `Writer.Create`; fails the test immediately on error. |
| `mustCreateRole(t, w, r)` | Inserts a `Role` row via `Writer.Create`; fails the test immediately on error. |
| `newUser(name)` | Returns a `*User` with a freshly generated ULID primary key and the given name. |
| `newRole(name)` | Returns a `*Role` with a freshly generated ULID primary key and the given name. |
| `requireUser(t, r, id)` | Asserts a `User` exists by ID; returns the row. |
| `requireUserGone(t, r, id)` | Asserts a `User` does NOT exist by ID. |
| `stubBreaker` | Minimal in-process `CircuitBreaker` stub; set `Open = true` to simulate an open circuit. |
| `alwaysInvalidUser` | Embeds `User`; overrides `VetForWrite` to always return an error. |

---

## 2. `DB` — Construction and Lifecycle

**File:** `db_test.go`

### `TestNew_Success` [IMPLEMENTED]
Opens a `*DB` with the SQLite dialector and no extra options.  
Checks: no error, returned pointer is non-nil.

### `TestNew_WithOptions` [IMPLEMENTED]
Opens a `*DB` passing `WithSlowQueryThreshold`, `WithMaxOpenConns`, `WithMaxIdleConns`,
`WithConnMaxLifetime`.  
Checks: no error; verifies the options survive into the resolved `options` struct via
white-box field reads on `d.opts`.

### `TestNew_PingCalledOnOpen` [IMPLEMENTED]
Opens a `*DB` against a valid SQLite path.  
Checks: `Ping` returns nil immediately after `New`, confirming the connection is live.

### `TestDB_Ping_Healthy` [IMPLEMENTED]
Calls `Ping` on an open `*DB`.  
Checks: returns nil.

### `TestDB_Close_ReleasesConnections` [IMPLEMENTED]
Calls `Close` on an open `*DB`.  
Checks: no error; a subsequent `Ping` returns a non-nil error.

### `TestDB_Escape_CallsFn` [IMPLEMENTED]
Calls `Escape` with a function that increments a local counter.  
Checks: fn is called exactly once; the `*gorm.DB` argument is non-nil.

### `TestDB_Escape_PropagatesError` [IMPLEMENTED]
Calls `Escape` with a function that returns a sentinel error.  
Checks: `Escape` returns that error (wrapped or as-is).

### `TestDB_Migrator_ReturnsNonNil` [IMPLEMENTED]
Calls `DB.Migrator()`.  
Checks: returned `*Migrator` is non-nil.

---

## 3. `DB.LookupByID` / `DB.SearchWhere`

**File:** `db_test.go`

### `TestLookupByID_Found` [IMPLEMENTED]
Inserts a `User`, then calls `LookupByID` with its ID.  
Checks: no error; returned struct matches the inserted data.

### `TestLookupByID_NotFound` [IMPLEMENTED]
Calls `LookupByID` with a random ID that does not exist.  
Checks: error satisfies `errors.IsNotFound`.

### `TestLookupByID_WithWhereClause_Match` [IMPLEMENTED]
Inserts a `User`, calls `LookupByID` with a correct ID and
`WithWhereClause("name = ?", correctName)`.  
Checks: no error; record is returned.

### `TestLookupByID_WithWhereClause_Mismatch` [IMPLEMENTED]
Inserts a `User`, calls `LookupByID` with a correct ID and
`WithWhereClause("name = ?", wrongName)`.  
Checks: error satisfies `errors.IsNotFound` because the where clause excludes the row.

### `TestSearchWhere_ReturnsMatching` [IMPLEMENTED]
Inserts three `User` rows with two distinct names. Calls `SearchWhere` filtering on one name.  
Checks: no error; exactly two rows are returned with the expected names.

### `TestSearchWhere_EmptyResult` [IMPLEMENTED]
Calls `SearchWhere` with a where clause that matches nothing.  
Checks: no error; returned slice is empty (not a not-found error).

### `TestSearchWhere_ReturnsAll_NoFilter` [IMPLEMENTED]
Inserts three `User` rows. Calls `SearchWhere("1 = 1", nil)`.  
Checks: no error; three rows are returned.

---

## 4. `DB.Create`

**File:** `db_test.go`

### `TestCreate_InsertsRow` [IMPLEMENTED]
Calls `Create` with a new `User`.  
Checks: no error; a subsequent `LookupByID` finds the row with matching fields.

### `TestCreate_DuplicatePrimaryKey_AlreadyExists` [IMPLEMENTED]
Creates the same `User` twice (same primary key).  
Checks: second call returns an error satisfying `errors.IsAlreadyExists`.

### `TestCreate_WithBeforeWrite_AbortOnError` [IMPLEMENTED]
Passes `WithBeforeWrite` returning a sentinel error.  
Checks: `Create` returns the error; no row is inserted (verified by `requireUserGone`).

### `TestCreate_WithBeforeWrite_CalledOnSuccess` [IMPLEMENTED]
Passes `WithBeforeWrite` that records a call.  
Checks: `Create` succeeds; the hook was called exactly once with the model value.

### `TestCreate_WithAfterWrite_CalledOnSuccess` [IMPLEMENTED]
Passes `WithAfterWrite` that records a call.  
Checks: `Create` succeeds; the hook was called exactly once.

### `TestCreate_WithAfterWrite_NotCalledOnError` [IMPLEMENTED]
Passes `WithBeforeWrite` returning an error AND `WithAfterWrite` recording a call.  
Checks: `Create` fails; `WithAfterWrite` hook was NOT called.

### `TestCreate_VetForWrite_CalledAndRejectsInvalid` [IMPLEMENTED]
Creates a `User` with an empty `Name` (rejected by `VetForWrite`).  
Checks: `Create` returns an error satisfying `errors.IsInvalidArgument`; no row is inserted.

### `TestCreate_WithSkipVetForWrite` [IMPLEMENTED]
Uses `alwaysInvalidUser` whose `VetForWrite` always returns an error.  
Checks: without `WithSkipVetForWrite` the create fails; with `WithSkipVetForWrite` it succeeds.

### `TestCreate_WithOperation_FillsOperationCorrectly` [IMPLEMENTED]
Calls `Create` with `WithOperation`.  
Checks: no error; operation is filled with `opType == create`, `typeName == user`, and `value == u`.

### `TestCreate_WithOplog_WritesOplogEntry` [IMPLEMENTED]
Calls `Create` with `WithOplog()` and check that an oplog entry is written. Subtests check that errors are returned when options are incomplete (missing keyID or missing mac backend/fn). Also check that domain option propagates to the oplog. 

### `TestCreate_WithTableName_OverridesTable` [IMPLEMENTED]
Pre-creates an `alt_users` table, then calls `Create` with `WithTableName("alt_users")`.  
Checks: the row lands in `alt_users`; the normal `users` table remains empty for that ID.

---

## 5. `DB.Update`

**File:** `db_test.go`

### `TestUpdate_ModifiesRow` [IMPLEMENTED]
Inserts a `User`, changes its `Name`, calls `Update`.  
Checks: no error; `LookupByID` returns the new name.

### `TestUpdate_NotFound` [IMPLEMENTED]
Calls `Update` for a `User` with a non-existent primary key.  
Checks: error satisfies `errors.IsNotFound`.

### `TestUpdate_WithColumns_RestrictsUpdate` [IMPLEMENTED]
Inserts a `User` with `Name = "Alice"` and `Email = "a@x.com"`. Calls `Update` with
`WithColumns("name")` setting `Name = "Bob"` and `Email = "b@x.com"`.  
Checks: name changed to `"Bob"`; email remains `"a@x.com"`.

### `TestUpdate_WithWhereClause_MatchingVersion` [IMPLEMENTED]
Inserts a `User` with `Version = 1`. Calls `Update` with
`WithWhereClause("version = ?", 1)` and `Version = 2`.  
Checks: no error; row now has `Version = 2`.

### `TestUpdate_WithWhereClause_StaleVersion` [IMPLEMENTED]
Same setup but passes `WithWhereClause("version = ?", 99)` (stale).  
Checks: error satisfies `errors.IsNotFound` because no rows are affected.

### `TestUpdate_WithBeforeWrite_AbortOnError` [IMPLEMENTED]
Passes `WithBeforeWrite` returning an error.  
Checks: `Update` fails; row is unchanged in DB.

### `TestUpdate_WithAfterWrite_CalledOnSuccess` [IMPLEMENTED]
Passes `WithAfterWrite` that records a call.  
Checks: `Update` succeeds; hook was called exactly once.

### `TestUpdate_WithOplog_WritesOplogEntry` [IMPLEMENTED]
Calls `Update` with `WithOplog()` and check that an oplog entry is written. Subtests check that errors are returned when options are incomplete (missing keyID or missing mac backend/fn). Also check that domain option propagates to the oplog. 

---

## 6. `DB.Delete`

**File:** `db_test.go`

### `TestDelete_RemovesRow` [IMPLEMENTED]
Inserts a `User`, calls `Delete`.  
Checks: no error; `requireUserGone` confirms the row is gone.

### `TestDelete_NotFound` [IMPLEMENTED]
Calls `Delete` for a `User` with a non-existent primary key.  
Checks: error satisfies `errors.IsNotFound`.

### `TestDelete_WithBeforeWrite_AbortOnError` [IMPLEMENTED]
Passes `WithBeforeWrite` returning an error.  
Checks: `Delete` fails; row still exists in DB.

### `TestDelete_WithAfterWrite_CalledOnSuccess` [IMPLEMENTED]
Passes `WithAfterWrite` that records a call.  
Checks: `Delete` succeeds; hook was called exactly once.

### `TestDelete_WithOplog_WritesOplogEntry` [IMPLEMENTED]
Calls `Delete` with `WithOplog()` and check that an oplog entry is written. Subtests check that errors are returned when options are incomplete (missing keyID or missing mac backend/fn). Also check that domain option propagates to the oplog. 

---

## 7. `DB.DeleteWhere`

**File:** `db_test.go`

### `TestDeleteWhere_RemovesMatchingRows` [IMPLEMENTED]
Inserts three `Role` rows with two distinct `Name` values. Calls `DeleteWhere` filtering
on one name.  
Checks: no error; the matching rows are gone; the non-matching row still exists.

### `TestDeleteWhere_NoMatchIsNotError` [IMPLEMENTED]
Calls `DeleteWhere` with a clause that matches nothing.  
Checks: no error (zero rows deleted is not an error).

### `TestDeleteWhere_DoesNotInvokeHooks` [IMPLEMENTED]
Passes `WithBeforeWrite` and `WithAfterWrite` hooks to `DeleteWhere`.  
Checks: neither hook is called (hooks are for single-row writes only).

---

## 8. `DB.DoTx` and Transactions

**File:** `db_test.go`

### `TestDoTx_Commit` [IMPLEMENTED]
Calls `DoTx` with a handler that creates a `User`.  
Checks: no error; the `User` is visible outside the transaction.

### `TestDoTx_Rollback_HandlerError` [IMPLEMENTED]
Calls `DoTx` with a handler that creates a `User` then returns a sentinel error.  
Checks: `DoTx` returns the error; the `User` is NOT visible outside (rollback occurred).

### `TestDoTx_MultipleWrites_Atomic` [IMPLEMENTED]
Calls `DoTx` with a handler that creates a `User` and a `Role`.  
Checks: both rows are visible after commit.

### `TestDoTx_MultipleWrites_Atomic_Rollback` [IMPLEMENTED]
Calls `DoTx` with a handler that creates a `User` and a `Role` then returns an error.  
Checks: neither row is visible after rollback.

### `TestDoTx_HandlerReceivesTransactionalReaderWriter` [IMPLEMENTED]
Inside a `DoTx` handler, reads a row written in the same transaction via the handler's
`Reader`.  
Checks: the uncommitted row is visible to reads within the same transaction.

### `TestDoTx_RetryOnRetryableError` [IMPLEMENTED]
Handler returns a `testRetryableErr` on the first attempt, succeeds on the second.  
Checks: `DoTx` retries and ultimately succeeds; handler was called exactly twice.  
> **Note:** Replace `testRetryableErr` with `mattn/go-sqlite3.ErrNoExtended(5)` once
> `gorm.io/driver/sqlite` is in `go.mod` and `isRetryable` is implemented.

### `TestDoTx_ExhaustsRetryLimit` [IMPLEMENTED]
Handler always returns `testRetryableErr` with `WithRetryLimit(2)`.  
Checks: `DoTx` returns an error with code `CodeUnavailable`; handler was called exactly
3 times (1 initial + 2 retries).

### `TestDoTx_ContextCancelledDuringRetry` [IMPLEMENTED]
Cancels the context after the first handler invocation; handler always returns `testRetryableErr`.  
Checks: `DoTx` returns an error; handler is not called more than twice after cancellation.

### `TestDoTx_WithBackoff_ConstBackoff` [IMPLEMENTED]
Uses `WithRetryLimit(1)` and `WithBackoff(ConstBackoff{Wait: 5ms})` with a one-shot
retryable error.  
Checks: `DoTx` succeeds; elapsed time is ≥ 5ms confirming the backoff was applied.

### `TestDoTx_WithBackoff_ExpBackoff` [IMPLEMENTED]
Uses `WithRetryLimit(3)` and `WithBackoff(ExpBackoff{Base: 1ms, Cap: 50ms})`.  
Checks: `DoTx` succeeds; each inter-attempt delay does not exceed Cap + scheduling slack.

---

## 9. `SwapSafeDB`

**File:** `swap_safe_db_test.go`

### Concurrency test technique — closed channels as broadcast signals

The locking tests (`TestSwapSafeDB_Swap_BlocksUntilInFlightComplete`,
`TestSwapSafeDB_Escape_HoldsReadLock`) coordinate goroutines using `chan struct{}`
channels that are **closed** rather than sent to.

In Go, receiving from a closed channel returns immediately with the zero value.
This makes `close(ch)` a **perfect broadcast**: every goroutine currently blocked
on `<-ch` — and every goroutine that blocks on `<-ch` in the future — is unblocked
at once, with no data allocation and no risk of a missed send.

A single send (`ch <- struct{}{}`) would only unblock one receiver and would
require careful buffering to avoid a deadlock if no receiver is ready yet.
`close` removes both concerns and makes the intent explicit: this is a
**one-time event**, not a data stream.

Each test uses two channels to implement a three-party handshake:

```
test goroutine          Escape goroutine          Swap goroutine
     |                        |                        |
     |   go Escape(fn) ------>|                        |
     |                        | fn starts              |
     |                        | close(fnStarted)       |
     <-fnStarted  <---------- |                        |
     |                        | blocked on <-fnRelease |
     |   go Swap() ---------------------------------->  |
     |                        |                    blocked on Lock()
     | time.After(50ms) OK    |                        |
     | close(fnRelease) ----> |                        |
     |                        | fn returns             |
     |                        | RUnlock() -----------> |
     |                        |                    Lock() acquired
     <-escapeDone <---------- |                        |
     <-swapDone  <--------------------------------------|
```

| Channel | Closed by | Waited on by | Meaning |
|---|---|---|---|
| `fnStarted` / `escapeStarted` | Escape goroutine | test goroutine | "read lock is now held" |
| `fnRelease` / `holdEscape` | test goroutine | Escape goroutine | "you may return from fn" |
| `escapeDone` / `swapDone` | each goroutine (via `defer close`) | test goroutine | "goroutine has exited" |

### `TestNewSwapSafe_WrapsDB` [IMPLEMENTED]
Calls `NewSwapSafe(db)`.  
Checks: returned pointer is non-nil; implements `ReadWriter`.

### `TestSwapSafeDB_Swap_ReplacesConnection` [IMPLEMENTED]
Opens two `*DB` instances against different SQLite files. Wraps the first in `SwapSafeDB`,
calls `Swap(ctx, db2.underlying)`.  
Checks: subsequent `LookupByID` calls resolve against the second connection.

### `TestSwapSafeDB_Swap_NilNewDB_Error` [IMPLEMENTED]
Calls `Swap(ctx, nil)`.  
Checks: returns error satisfying `errors.IsInvalidArgument`.

### `TestSwapSafeDB_Swap_ClosesOldConnection` [IMPLEMENTED]
After a successful `Swap`, pings the old raw connection.  
Checks: the old connection is closed.

### `TestSwapSafeDB_Swap_BlocksUntilInFlightComplete` [IMPLEMENTED]
Starts a long-running read in a goroutine. Concurrently calls `Swap`.  
Checks: `Swap` does not complete until the read goroutine releases its read lock;
no data race under `go test -race`.

### `TestSwapSafeDB_ConcurrentReads_NoRace` [IMPLEMENTED]
Launches 50 goroutines all calling `LookupByID` concurrently on a `SwapSafeDB`.  
Checks: all reads succeed without a data race (`go test -race`).

### `TestSwapSafeDB_Escape_HoldsReadLock` [IMPLEMENTED]
Calls `Escape` on a `SwapSafeDB` while concurrently calling `Swap`.  
Checks: `Swap` waits for `Escape`'s fn to finish; no data race.

### `TestSwapSafeDB_DelegatesAllMethods` [IMPLEMENTED]
Exercises `LookupByID`, `SearchWhere`, `Create`, `Update`, `Delete`, `DeleteWhere`,
`DoTx` via the `SwapSafeDB` wrapper.  
Checks: each method produces identical semantics to calling the underlying `*DB` directly.

---

## 10. Generic Helpers

**File:** `generics_test.go`

### `TestLookupBy_TypedResult` [UNIMPLEMENTED]
Calls `db.LookupBy[User](ctx, r, id)`.  
Checks: no error; result type is `*User`; fields match the inserted row.

### `TestLookupBy_NotFound` [UNIMPLEMENTED]
Calls `db.LookupBy[User](ctx, r, unknownID)`.  
Checks: returns `(nil, err)` satisfying `errors.IsNotFound`.

### `TestSearchWhere_TypedSlice` [UNIMPLEMENTED]
Calls `db.SearchWhere[User](ctx, r, "name = ?", []any{"Alice"})`.  
Checks: returns `[]*User`; all elements have the expected name.

### `TestSearchWhere_EmptySlice` [UNIMPLEMENTED]
Calls `db.SearchWhere[User](ctx, r, "name = ?", []any{"NoSuchName"})`.  
Checks: returns empty `[]*User`, not an error.

### `TestCreate_Generic` [UNIMPLEMENTED]
Calls `db.Create[User](ctx, w, &user)`.  
Checks: no error; `LookupBy` finds the row.

### `TestUpdate_Generic` [UNIMPLEMENTED]
Calls `db.Update[User](ctx, w, &updatedUser)`.  
Checks: no error; `LookupBy` returns the updated fields.

### `TestDelete_Generic` [UNIMPLEMENTED]
Calls `db.Delete[User](ctx, w, &user)`.  
Checks: no error; `LookupBy` satisfies `errors.IsNotFound`.

### `TestDeleteWhere_Generic` [UNIMPLEMENTED]
Calls `db.DeleteWhere[User](ctx, w, "name = ?", []any{"Alice"})`.  
Checks: matching rows deleted; non-matching rows untouched.

---

## 11. `wrapError` / `isRetryable`

**File:** `errors_test.go`

### `TestWrapError_RecordNotFound` [UNIMPLEMENTED]
Passes `gorm.ErrRecordNotFound` to `wrapError`.  
Checks: result satisfies `errors.IsNotFound`.

### `TestWrapError_DuplicatedKey` [UNIMPLEMENTED]
Passes `gorm.ErrDuplicatedKey` to `wrapError`.  
Checks: result satisfies `errors.IsAlreadyExists`.

### `TestWrapError_ForeignKeyViolated` [UNIMPLEMENTED]
Passes `gorm.ErrForeignKeyViolated` to `wrapError`.  
Checks: result satisfies `errors.IsFailedPrecondition`.

### `TestWrapError_InvalidData` [UNIMPLEMENTED]
Passes `gorm.ErrInvalidData` to `wrapError`.  
Checks: result satisfies `errors.IsInvalidArgument`.

### `TestWrapError_PrimaryKeyRequired` [UNIMPLEMENTED]
Passes `gorm.ErrPrimaryKeyRequired` to `wrapError`.  
Checks: result satisfies `errors.IsInvalidArgument`.

### `TestWrapError_PreservesExistingDomainError` [UNIMPLEMENTED]
Passes a `*errors.Error` with code `CodeUnauthenticated` to `wrapError`.  
Checks: returned error still has code `CodeUnauthenticated` (not overwritten);
the `Op` chain is extended.

### `TestWrapError_UnknownError_CodeInternal` [UNIMPLEMENTED]
Passes a plain `stderrors.New("random")` to `wrapError`.  
Checks: result has code `CodeInternal`.

### `TestIsRetryable_PostgresSerializationFailure` [UNIMPLEMENTED]
Wraps a fake Postgres error with SQLSTATE `40001`.  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_PostgresDeadlock` [UNIMPLEMENTED]
Wraps a fake Postgres error with SQLSTATE `40P01`.  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_SQLiteBusy` [UNIMPLEMENTED]
Wraps a SQLite error with numeric code `5` (SQLITE_BUSY).  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_SQLiteLocked` [UNIMPLEMENTED]
Wraps a SQLite error with numeric code `6` (SQLITE_LOCKED).  
Checks: `isRetryable` returns `true`.

### `TestIsRetryable_NonRetryable` [UNIMPLEMENTED]
Passes `gorm.ErrRecordNotFound` to `isRetryable`.  
Checks: returns `false`.

---

## 12. `Backoff` Implementations

**File:** `tx_test.go`

### `TestConstBackoff_AlwaysReturnsSameDelay` [UNIMPLEMENTED]
Calls `ConstBackoff{Wait: 50ms}.Next(attempt)` for attempts 0, 1, 5, 100.  
Checks: every call returns exactly `50ms`.

### `TestExpBackoff_IncreasesWithAttempt` [UNIMPLEMENTED]
Calls `ExpBackoff{Base: 10ms, Cap: 500ms}.Next(attempt)` for attempts 0 through 10.  
Checks: the ceiling is non-decreasing; no value exceeds `Cap`; all values are ≥ 0.

### `TestExpBackoff_NeverExceedsCap` [UNIMPLEMENTED]
Calls `ExpBackoff{Base: 100ms, Cap: 200ms}.Next(100)`.  
Checks: returned duration is ≤ `200ms`.

### `TestExpBackoff_ZeroBaseDefaultsTo20ms` [UNIMPLEMENTED]
Constructs `ExpBackoff{}` (zero value).  
Checks: `Next(0)` returns a duration in `[0, 1s)` — the 20ms base default applies
and the call does not panic.

---

## 13. `Migrator`

**File:** `migrate_test.go`

### `TestMigrator_Register_AccumulatesMigrations` [UNIMPLEMENTED]
Calls `Register` twice, each with one migration.  
Checks: the internal `migrations` slice has length 2.

### `TestMigrator_Migrate_AppliesAll` [UNIMPLEMENTED]
Registers two migrations (each creates a distinct table). Calls `Migrate`.  
Checks: no error; both tables exist in the database.

### `TestMigrator_Migrate_Idempotent` [UNIMPLEMENTED]
Calls `Migrate` twice with the same migrations.  
Checks: second call returns no error; tables have not been re-created or duplicated.

### `TestMigrator_Migrate_AppliesInIDOrder` [UNIMPLEMENTED]
Registers migrations in reverse order (ID `"B"` before `"A"`).  
Checks: they are applied in ascending ID order.

### `TestMigrator_RollbackLast_RevertsMostRecent` [UNIMPLEMENTED]
Applies two migrations (`"A"` and `"B"`). Calls `RollbackLast`.  
Checks: no error; migration `"B"`'s table no longer exists; `"A"`'s table still exists.

### `TestMigrator_RollbackLast_NilRollback_Error` [UNIMPLEMENTED]
Applies a migration whose `Rollback` field is nil. Calls `RollbackLast`.  
Checks: returns an error (irreversible migration cannot be rolled back).

### `TestMigrator_RollbackTo_RevertsRange` [UNIMPLEMENTED]
Applies three migrations (`"A"`, `"B"`, `"C"`). Calls `RollbackTo("B")`.  
Checks: both `"B"` and `"C"` are reverted; `"A"` remains applied.

---

## 14. `OplogEntry` / `VerifyOplogEntry`

**File:** `oplog_test.go`

### `TestVerifyOplogEntry_ValidHMAC` [UNIMPLEMENTED]
Builds a signed `OplogEntry` via `computeHMAC`, then calls `VerifyOplogEntry` with the
correct key.  
Checks: returns nil.

### `TestVerifyOplogEntry_TamperedOp` [UNIMPLEMENTED]
Alters `entry.Op` after signing and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_TamperedMetadata` [UNIMPLEMENTED]
Alters `entry.Metadata` after signing and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_TamperedHMAC` [UNIMPLEMENTED]
Overwrites `entry.HMAC` with a random string and calls `VerifyOplogEntry`.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_WrongKey` [UNIMPLEMENTED]
Calls `VerifyOplogEntry` with a key different from the one used to sign.  
Checks: returns error with code `CodeDataLoss`.

### `TestVerifyOplogEntry_NilEntry` [UNIMPLEMENTED]
Calls `VerifyOplogEntry(ctx, nil, key)`.  
Checks: returns error satisfying `errors.IsInvalidArgument`.

### `TestVerifyOplogEntry_EmptyKey` [UNIMPLEMENTED]
Calls `VerifyOplogEntry(ctx, entry, nil)`.  
Checks: returns error satisfying `errors.IsInvalidArgument`.

### `TestWriteOplogEntry_InsertsRow` [UNIMPLEMENTED]
Calls `Create` with `WithOplogMessage` and queries `oplog_entries` directly.  
Checks: exactly one row exists; `op`, `type_name`, `wrapper`, and `metadata` match the
`OplogMessage`; `PublicID` starts with `"opl_"`; `HMAC` is non-empty.

### `TestWriteOplogEntry_AtomicWithParentWrite_Rollback` [UNIMPLEMENTED]
Calls `DoTx` with a handler that creates a `User` with `WithOplogMessage`, then returns
an error.  
Checks: neither the `User` row nor the `oplog_entries` row is present after rollback.

---

## 15. `gormLogger`

**File:** `logger_test.go`

### `TestGORMLogger_LogMode_ReturnsNewLogger` [UNIMPLEMENTED]
Calls `LogMode(gormlogger.Info)` on a `gormLogger`.  
Checks: returns a non-nil `gormlogger.Interface`; the original logger's level is unchanged.

### `TestGORMLogger_Info_DoesNotPanic` [UNIMPLEMENTED]
Calls `Info(ctx, "test message", "key", "val")`.  
Checks: does not panic.

### `TestGORMLogger_Warn_DoesNotPanic` [UNIMPLEMENTED]
Calls `Warn(ctx, "test message")`.  
Checks: does not panic.

### `TestGORMLogger_Error_DoesNotPanic` [UNIMPLEMENTED]
Calls `Error(ctx, "test error message")`.  
Checks: does not panic.

### `TestGORMLogger_Trace_SlowQuery_LogsWarn` [UNIMPLEMENTED]
Calls `Trace` with `fc` returning an elapsed duration exceeding `slowThreshold`.  
Checks: a `slog` test handler captures exactly one `Warn`-level record with the
`"slow query"` message.

### `TestGORMLogger_Trace_QueryError_LogsError` [UNIMPLEMENTED]
Calls `Trace` with `fc` returning a non-nil error.  
Checks: a `slog` test handler captures exactly one `Error`-level record with the
`"query error"` message.

### `TestGORMLogger_Trace_NormalQuery_LogsDebug` [UNIMPLEMENTED]
Calls `Trace` with a fast query and no error.  
Checks: a `slog` test handler captures exactly one `Debug`-level record with the
`"query"` message.

---

## 16. `CircuitBreaker` Integration

**File:** `circuit_breaker_test.go`

These tests use the `stubBreaker` defined in `testhelper_test.go` — no external library.

### `TestCircuitBreaker_ClosedState_PassesThrough` [UNIMPLEMENTED]
Configures `WithCircuitBreaker` with a `stubBreaker{Open: false}`.  
Calls `DB.Create`.  
Checks: `Execute` was called; the INSERT succeeds.

### `TestCircuitBreaker_OpenState_ReturnsUnavailable` [UNIMPLEMENTED]
Configures `WithCircuitBreaker` with a `stubBreaker{Open: true}`.  
Calls `DB.Create`.  
Checks: returns error with code `CodeUnavailable`; the row was not inserted.

### `TestCircuitBreaker_State_Observable` [UNIMPLEMENTED]
Calls `State()` on `stubBreaker` instances in `CircuitClosed`, `CircuitHalfOpen`, and
`CircuitOpen` states.  
Checks: `State()` returns the expected `CircuitState` constant in each case.
