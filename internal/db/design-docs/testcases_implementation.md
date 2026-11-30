# `internal/dbv2` — Test Case Implementation Notes

> **Superseded.** These cases target the v2 surface. The v3 layer ([`persistent-storage-spec-v3.md`](./persistent-storage-spec-v3.md)) keeps the construction, `DoTx`, error-translation, logging, backoff and breaker cases, ported to `Handle`/`Execute` in `internal/dbv2/*_test.go`; the CRUD, option, hook, oplog, replica and `SwapSafeDB` cases are removed with the features they tested.

Companion to [`testcases.md`](./testcases.md). It records every place where the
implemented suite departs from the planned one, so the two documents can be read
side by side: the first column is always the test case number from
`testcases.md`.

Scope of this pass: every **P0**, **P1** and **P2** case. Cases marked P3, P5 or
P6 in `testcases.md` are untouched and carry no `[IMPLEMENTED]` mark.

Everything below is a deviation, an omission, or a note about how a case had to
be realized. Cases that were implemented exactly as written are not listed.

---

## 1. Summary

| | Count |
|---|---|
| P0/P1/P2 cases marked `[IMPLEMENTED]` | 249 |
| P0/P1/P2 cases **not** implemented (see §3) | 0 |
| Test files added | 9 |
| Suite status | green — SQLite and `POSTGRES=1`, under `-race` |

**Files.** As per the conventions of `testcases.md`, with one addition and one
relocation, both explained in §2:

| File | Sections |
|---|---|
| `interfaces_test.go` | 1 |
| `errors_codes_test.go` | 2 — *relocated*, see §2.1 |
| `options_test.go` | 3, 4 |
| `errors_test.go` | 5, 6 |
| `tx_test.go` | 7 |
| `circuit_breaker_test.go` | 8.1, 8.2 |
| `logger_test.go` | 9 |
| `db_test.go` | 10, 11, 12, 13 |
| `generics_test.go` | 16 |
| `mock_test.go` | *added* — shared mock, see §2.2 |

---

## 2. Structural deviations

### 2.1 §2 lives in `dbv2`, not `internal/errors`

| # | Deviation |
|---|---|
| 2.1 – 2.13 | `testcases.md` places these in `internal/errors/codes_test.go`. They are implemented in `internal/dbv2/errors_codes_test.go` instead, because the task requires every test to be implemented in the `dbv2` package. Nothing is lost: every element under test (the `Code` constants, the `Is*` predicates, `GRPCCode`) is exported, and `dbv2` is the package that depends on those meanings being distinct. If the suite is ever split by package, this file moves wholesale. |

### 2.2 A shared `ReadWriter` mock in `mock_test.go`

| # | Deviation |
|---|---|
| 1.5, 16.3, 16.9, 16.11, 16.13, 16.15, 16.16, 16.18 | These need a `ReadWriter` that records the options a call received. The mock lives in its own file, `mock_test.go`, rather than in the file of any one section, because eight cases across two sections share it. It is hand-written rather than `gomock`-generated: the cases assert on the **resolved** option set, and options arrive as a `[]Option` of opaque funcs that only `getOpts` can make assertable — a matcher cannot express that. `testcases.md` allows either ("a hand-written (or gomock) `ReadWriter` stub"). |

### 2.3 New fixtures in `db_test.go`

Three fixtures were introduced that `testhelper_test.go` does not provide.

| # | Fixture | Why |
|---|---|---|
| 12.2.5, 12.2.6, 12.2.10, 12.3.5 | `versionedItem` — a model with a `row_version` column and a nullable `name` column | 12.2.10 explicitly asks for "a custom model with a different version column". The same model also serves the `WithNullPaths` cases: after `create_time`/`update_time` were made nullable, `User` has no other nullable scalar column, so "this column became NULL" is not expressible on it. |
| 11.1.7, 12.1.4 | `ShadowUser` — a flat struct mirroring `User`'s columns in `users_shadow` | The alternate table `WithTableName` targets. It is a separate struct rather than `User` under a table override because `User` carries relation fields (`Role`, `Metadata`) and GORM's migrator panics in `ReorderModels` when a table override is applied to it. |
| 12.5.* | `insertUserSQL` — a raw INSERT statement constant | Shared by the `Exec` cases so each test body reads as a single act. |

### 2.4 The `[PG]` tests and how they are selected

| # | Deviation |
|---|---|
| 13.22, 13.23, 13.28 | `testcases.md` says `[PG]` tests "belong in an integration suite against a real server", without saying how one is selected. They live in `db_test.go` beside their siblings and gate themselves at run time: `setupPostgresDB` skips unless `POSTGRES=1`, and builds its DSN from `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE`, defaulting to `127.0.0.1`, `5433`, `citius`, `citius`, `citius_test`. A plain `go test ./internal/dbv2/` therefore needs no external service and reports them as skipped; `POSTGRES=1 go test ./internal/dbv2/` runs them. Every other test runs on SQLite always, whatever `POSTGRES` is set to. |

The PostgreSQL database is shared rather than per-test, so `setupPostgresDB`
truncates the test tables on the way in as well as on the way out: a test must
neither inherit rows from its predecessor nor leave any for its successor. The
table list is derived from `testModels`, so a model added to the suite reaches
both dialects without a second edit.

### 2.5 Cases added during implementation

| # | Added because |
|---|---|
| 12.1.18, 12.2.17, 12.3.14 | §12.4 shows that each hook runs and that a hook error rolls the *statement* back, but nothing showed the property a caller relies on: the before-hook's write, the statement and the after-hook's write are one unit. These three drive a failure at each of the three stages and assert that none of the effects survives — the hooks' own rows included, which is what distinguishes a real rollback from a statement that simply never ran. |
| 12.1.17, 12.2.16 | The transaction the layer opens for the hooks must supply the timestamp, not the statement clock. Added after a defect where the two differed by microseconds. |
| 4.4.5, 12.4.9, 12.4.10, 12.4.11 | The `WithHooksRetries` option and the rule that hooks may not be used inside a transaction, both introduced in phase 2. |
| 8.9, 13.27, 13.28, 13.29 | Behaviour that existed in the code with no case describing it: the breaker preceding the hooks' transaction, the dialect refusing an isolation level it cannot provide, `DEFERRABLE`, and the rollback-failure log. |

### 2.6 One test function per case, with these exceptions

| # | Deviation |
|---|---|
| 12.2.10 | `TestUpdate_WithVersionColumn_Custom` contains two subtests, `matching` and `stale`. The case asks only that "the guard applies to the named column"; a guard is only shown to be *applied* if it both admits the right version and rejects the wrong one, so both directions are asserted in the one function. |
| 12.3.5 | `TestDelete_WithVersionColumn_Custom`, same reasoning: a stale guard then a matching one, in one function. |
| 12.2.11, 12.3.6 | The case text ("1 on success, 0 on a stale guard") is two assertions, implemented as two acts inside one function, as the case names imply. |
| 12.2.12 | `TestUpdate_WithWhereClause_Guard` additionally asserts that the *same* predicate, satisfied, does apply the write. Without that half, a guard that silently rejected everything would pass. |
| 8.2 | `TestStubBreaker_ClosedPassesThrough` also exercises the stub's open path. The whole of §8.3–8.8 (phase 5) rests on "an open breaker never calls `fn`", and the helper's sanity check is where that belongs. |
| 9.9 | `TestGORMLogger_InfoWarnError_Emit` adds a fourth assertion, on the printf-style form (`Warn(ctx, "replicas: %d", 3)`), covering `formatGORMMessage`. |
| 5.7 | `TestWrapError_NeverProducesStaleVersion` is table-driven over 19 inputs (GORM sentinels, stdlib sentinels, SQLite messages, fabricated `*pgconn.PgError`s) rather than the unspecified number the case implies. |

---

## 3. P0/P1 cases **not** implemented

**None.** Every P0 and P1 case is implemented.

12.1.12 and 12.1.13 were initially skipped as `[PG]` and are now implemented on
SQLite — the marking was incorrect. `ON CONFLICT` had been swept into the
specification's list of Postgres-specific semantics (§1) alongside advisory
locks, `SKIP LOCKED` and SQLSTATE 40001, but unlike those SQLite implements it
(upserts since 3.24.0, June 2018). Both cases were verified to pass against
SQLite exactly as written, with the primary key and with a composite unique index
as the conflict target. The `[PG]` mark has been removed from `testcases.md`,
along with a note on the one genuine divergence — `ON CONFLICT ON CONSTRAINT
<name>` is Postgres-only, and the layer does not expose it.

Note that 5.11 (`TestClassifyDriverError_PostgresSQLSTATE`), though marked
`[PG]`, **is** implemented: its own case text says it "uses fabricated
`*pgconn.PgError` values, so it needs the driver but not a live server".

---

## 4. Limitations recorded during implementation

### 4.1 §12.1 — `Create` is single-value only

`testcases.md` §12.1 opens with: *"All testcases for `Create` must run with a
single value and an array of values."*

`Create` currently supports **single-row creation only**. Passing a slice panics
in `setCreateAndUpdateTime`, which calls `field.Set` on a value that is not a
struct. Every 12.1 test is therefore implemented with a single value, on the
project owner's decision to record this as a limitation rather than change
`Create` in this pass.

| # | Implemented as |
|---|---|
| 12.1.1, 12.1.2, 12.1.3, 12.1.4, 12.1.5, 12.1.7, 12.1.11, 12.1.12, 12.1.13, 12.1.15, 12.1.17 | Single value only. The array half of each case is outstanding. |

When array support lands, the shape to restore is a `single value` / `array of
values` subtest pair per case; the assertions are otherwise identical. Note that
a Go **array** (as opposed to a slice) cannot be supported without the caller
passing a pointer: `reflect.ValueOf` copies an array, so its elements are not
addressable and GORM's field setters cannot write them.

Related and already covered: 12.2.15 pins that `Update` **rejects** a slice with
`CodeInvalidArgument`, so the two methods are not silently inconsistent.

### 4.2 12.1.5 — assertion relaxed from a code to an error

The case originally required `CodeInvalidArgument`. During implementation it was
found that a `VetForWrite` failure surfaces with whatever code the validator
chose (`CodeInternal` for a plain error), because the layer does not reassign a
validator's meaning. The specification statement in §5 requiring
`ErrInvalidArgument` was removed by the project owner, and `testcases.md` 12.1.5
now reads "rejected with an error". The test asserts the error and that the
validator's own message reaches the caller, plus that no row is inserted.

### 4.3 12.2.14 — concurrency shape

The case says "two goroutines read the same version and update concurrently".
Implemented with a closed channel as the start signal (the §15 broadcast
pattern), and each goroutine given a `proto.Clone` of the model. The deep clone
is load-bearing: sharing the embedded `*testhelper.User` between goroutines makes
GORM's field setters race on the same fields, which `-race` reports as a defect
of the test rather than of the layer under test.

### 4.4 11.3.2 / 16.6 — "empty slice" is asserted differently at the two levels

11.3.2 asserts `Reader.FindWhere` leaves the destination empty; 16.6 asserts the
generic `FindWhere[T]` returns a **non-nil** empty slice. The stronger non-nil
guarantee is the generic helper's, not the interface method's, which is why only
16.6 asserts it.

### 4.5 13.29 — resolved: `runInTx` no longer uses GORM's `Transaction`

*Previously recorded here as the suite's one known failure.* The diagnosis was
right and the fix has since been applied, so the note is kept only to explain why
the transaction code looks the way it does.

`logRollbackFailure` inspected `session.Error`, but GORM's `Transaction` performs
the rollback on a *different* `*gorm.DB` instance: in its non-nested branch it
does `tx := db.Begin(...)` and later `tx.Rollback()`, which `AddError`s onto `tx`,
not onto the session the layer held. The savepoint branch did record on the
session, so the check worked for nested transactions and was dead for top-level
ones — the more common case by far.

The deeper problem was that `Transaction` **discards** the result of `Rollback`
and `RollbackTo` altogether, so no arrangement of that API could report a failed
rollback faithfully. `runInTx` now issues `BEGIN` / `COMMIT` / `ROLLBACK` itself
(and `SAVEPOINT` / `ROLLBACK TO` for a nested transaction), captures the
rollback's own error, logs it, and joins it onto the returned error as
`CodeFailedRollback` — see §4.8.

The test also had to change: closing the pool underneath an open transaction does
*not* break the rollback, since `database/sql` keeps the transaction's own
connection alive until it finishes, so the original fixture would have passed
against any implementation. 13.29 now provokes the failure from a wrapper driver
(`failRollbackDialector`) that performs the real rollback and then reports an
error.

### 4.6 13.18–13.20 are implemented

*Previously recorded in §6 as "P2 and unwritten".* All three nested-transaction
cases exist and pass: `TestDoTx_Nested_WithNestedTransaction_InnerFailureIsRecoverable`,
`TestDoTx_Nested_WithNestedTransaction_SuccessCommitsWithOuter` and
`TestDoTx_WithNestedTransaction_OutsideTransaction_NoEffect`.

### 4.7 Cases whose assertion needed raw SQL rather than a Go value

| # | Note |
|---|---|
| 12.2.5, 12.2.6 | "The named column becomes NULL" cannot be observed from a scanned Go value, where `NULL` and `""` are the same zero value. The helper `itemNameIsNull` asks the database directly (`SELECT name IS NULL …`). |

---

### 4.8 §9.11 moved to `db_test.go`, and `Open` gained its own cases

`TestNew_InstallsLogger` is listed in `testcases.md` under §10 as 10.22 rather
than under §9: it asserts what `New` wires into the GORM config, not how the
logger behaves once wired, so it belongs with the other construction cases. §9's
own cases drive `newGORMLogger` directly.

`Open` had no cases of its own — every §10 case constructed through `New`, leaving
the one thing `Open` does (turn a `DBName` and a URL into a dialector) unasserted.
10.18–10.21 close that, and run over both dialects, with the PostgreSQL subtest
skipping unless `POSTGRES=1`.

`captureLogs` returns a buffer and a `*slog.Logger` rather than swapping the slog
default, so the logger cases no longer mutate process-wide state; the code under
test receives it through `WithLogger`.

Test databases moved from `internal/dbv2/testdb/<TestName>.db` to the temporary
directory Go gives each test. The old scheme wrote into the working tree, where a
forgotten `os.Remove` showed up as an untracked file, and each helper had to
remember its own cleanup — `provokeSQLiteBusy` had not. Its intended benefit, a
database left behind for post-mortem inspection, never existed: the cleanup ran
`os.Remove` unconditionally, and `t.Cleanup` fires on `t.Fatal` and on a panic
too. `testDBPath(t, label)` now returns a path under `t.TempDir()`, and `label`
only has to be unique within the test.

### 4.9 A failed rollback carries two meanings

`CodeFailedRollback` (24) is joined onto the error that ended the transaction
rather than replacing it, so `IsFailedRollback` and the cause's own predicate both
answer true — see 2.15 and 13.29. Retryability is inherited from the cause: a
failed rollback is nearly always a connection that died, taking the server-side
transaction with it, so the next attempt starts clean. A caller unwilling to
replay a transaction whose undo is unconfirmed refuses it with `WithRetryable`
(13.30).

## 5. Defects found by this suite

Recorded because they are the suite's return on investment, and because several
tests exist in their present shape only as a result. All were fixed by the
project owner during implementation, except where noted.

| Found by | Defect |
|---|---|
| 11.1.4, 11.3.4 | `LookupByID` / `FindWhere` did not validate `dest` and **panicked** inside GORM's scanner on a non-pointer / non-slice destination, instead of returning `CodeInvalidArgument`. |
| 4.1.2 | `WithReadReplicas()` with no arguments stored a nil slice rather than an empty non-nil one. |
| 13.3 | `schemaOf` parsed into the **shared** `db.underlying.Statement`, so a second write of a *different* model through the same handle was aimed at the first model's table (`table roles has no column named email`). This affects any repository writing two model types — the `Key` + `KeyVersion` case the specification is built around. |
| 13.7 | A panic in a `DoTx` handler left the transaction open: no `recover`, so no rollback. The next write blocked for the full SQLite busy timeout and failed `database is locked`. |
| 12.1.2 | *Test-infrastructure defect.* `openRawGORM` opened its handle with a bare `gorm.Config{}` while `New` sets `TranslateError: true`, so every `setupDB`-based test ran against a differently-configured GORM than production and unique violations never reached `gorm.ErrDuplicatedKey`. `setupDB` now goes through `Open`. |
| 12.1.15 | *Model defect.* `create_time` / `update_time` were `NOT NULL` with no default and no test factory set them, so no row could be arranged through raw GORM at all. The columns were made nullable. |

---

## 6. Renamed cases

`WithSavepoint` was renamed to `WithNestedTransaction` during phase 2, together
with a change of meaning: the option no longer describes a mechanism (a
savepoint) but a decision (always open a transaction), and the savepoint is
simply what GORM emits when that transaction is opened inside another. The cases
below were renamed with it; the numbers are unchanged, so a reader following
`testcases.md` finds them in place.

| # | Was | Now |
|---|---|---|
| 4.5.6 | `TestWithSavepoint_SetsFlag` | `TestWithNestedTransaction_SetsFlag` |
| 13.18 | `TestDoTx_Nested_WithSavepoint_InnerFailureIsRecoverable` | `TestDoTx_Nested_WithNestedTransaction_InnerFailureIsRecoverable` |
| 13.19 | `TestDoTx_Nested_WithSavepoint_SuccessCommitsWithOuter` | `TestDoTx_Nested_WithNestedTransaction_SuccessCommitsWithOuter` |
| 13.20 | `TestDoTx_WithSavepoint_OutsideTransaction_NoEffect` | `TestDoTx_WithNestedTransaction_OutsideTransaction_NoEffect` |

All four are implemented: 4.5.6 in `options_test.go`, and 13.18–13.20 in
`db_test.go`.

---

## 7. Suite-wide conditions

Both conditions from the phase-0 acceptance section of `testcases.md` hold:

- The whole package runs clean under `-race`.
- No test reaches into `*gorm.DB` except through the documented raw-GORM helpers
  or `Escape`. The raw handle returned by `setupDB` is used for arrangement and
  assertion only; every act under test goes through `Reader` / `Writer`.
