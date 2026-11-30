# `internal/dbv2` — Test Case Specification

> **Superseded.** These cases target the v2 surface. The v3 layer ([`persistent-storage-spec-v3.md`](./persistent-storage-spec-v3.md)) keeps the construction, `DoTx`, error-translation, logging, backoff and breaker cases, ported to `Handle`/`Execute` in `internal/dbv2/*_test.go`; the CRUD, option, hook, oplog, replica and `SwapSafeDB` cases are removed with the features they tested.

Planned test cases for the surface declared in **Phase 0 — Foundation** of
[`gorm-persistent-storage-spec.md`](./gorm-persistent-storage-spec.md).

None of these are implemented yet. The helpers they rely on are, in
`internal/dbv2/testhelper_test.go`.

---

## Conventions

**Files.** One `_test.go` per source file: `options_test.go`, `errors_test.go`,
`db_test.go`, `swap_safe_db_test.go`, `generics_test.go`, `logger_test.go`,
`circuit_breaker_test.go`, `tx_test.go`, `interfaces_test.go`.

**Phase column.** Phase 0 declares the whole surface but implements only what
carries no behaviour. A test's phase is the phase whose implementation it
verifies — a §5 test cannot pass before `SwapSafeDB.Swap` exists. Tests marked
**P0** are runnable as soon as the phase-0 bodies land and form the acceptance
suite for this phase.

**Dialect.** Unmarked tests run on the per-test SQLite database from `setupDB`.
Tests marked **[PG]** depend on PostgreSQL semantics and belong in an
integration suite against a real server; they must not be written against
SQLite, where they would either not compile a valid statement or silently pass
for the wrong reason.

`ON CONFLICT` is deliberately **not** among them, despite appearing in the
specification's list of Postgres-specific semantics (§1): SQLite has supported
upserts since 3.24.0, and the column-list conflict target this layer exposes is
the portable spelling. Only `ON CONFLICT ON CONSTRAINT <name>`, which the layer
does not expose, is Postgres-only.

**Arrange raw, act through the layer.** Seed with `mustCreateUser` /
`mustCreateRole` (raw GORM) and assert effects with `requireUserRow` /
`requireUserRowGone` / `countUserRows` (raw GORM). Use `requireUser` /
`requireUserGone` only where the read path is itself under test. Seeding through
the same method a test exercises makes a failure ambiguous.

---

## Table of contents

1. [Compile-time contracts](#1-compile-time-contracts) — `interfaces_test.go`
2. [Error codes in `internal/errors`](#2-error-codes-in-internalerrors)
3. [Option resolution](#3-option-resolution) — `options_test.go`
4. [Option constructors](#4-option-constructors) — `options_test.go`
5. [Error translation](#5-error-translation) — `errors_test.go`
6. [Retry classification](#6-retry-classification) — `errors_test.go`
7. [Backoff](#7-backoff) — `tx_test.go`
8. [Circuit breaker](#8-circuit-breaker) — `circuit_breaker_test.go`
9. [Logger](#9-logger) — `logger_test.go`
10. [`DB` construction and lifecycle](#10-db-construction-and-lifecycle) — `db_test.go`
11. [`DB` read path](#11-db-read-path) — `db_test.go`
12. [`DB` write path](#12-db-write-path) — `db_test.go`
13. [`DB` transactions](#13-db-transactions) — `db_test.go`
14. [`DB` advisory locks](#14-db-advisory-locks) — `db_test.go`
15. [`SwapSafeDB`](#15-swapsafedb) — `swap_safe_db_test.go`
16. [Generic helpers](#16-generic-helpers) — `generics_test.go`
17. [`internal/oplog` — operation recording](#17-internaloplog--operation-recording) — `operation_test.go`
18. [Coverage matrix](#18-coverage-matrix)
19. [Limitations and future considerations](#limitations-and-future-considerations)

---

## 1. Compile-time contracts

**File:** `interfaces_test.go`

These are assertions the compiler makes; they exist so a regression is a build
failure with an explanatory name rather than a puzzling error at a call site.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 1.1 | `TestDBSatisfiesReadWriter` | `var _ ReadWriter = (*DB)(nil)` | P0 [IMPLEMENTED] |
| 1.2 | `TestSwapSafeDBSatisfiesReadWriter` | `var _ ReadWriter = (*SwapSafeDB)(nil)` | P0 [IMPLEMENTED] |
| 1.3 | `TestReaderHasNoGORMInSignatures` | Reflection over `Reader`: no method parameter or result mentions `*gorm.DB`. The seam is worthless if it leaks the ORM. | P0 [IMPLEMENTED] |
| 1.4 | `TestWriterHasNoGORMInSignatures` | Same for `Writer`. `Escape` is deliberately not part of either interface. | P0 [IMPLEMENTED] |
| 1.5 | `TestMockReadWriterIsSufficientForARepository` | A hand-written (or gomock) `ReadWriter` stub is accepted everywhere a repository needs one, with no type assertion to `*DB`. This is the acceptance condition from §11 of the spec. | P0 [IMPLEMENTED] |
| 1.6 | `TestTxHandlerReceivesReaderAndWriter` | `TxHandler`'s signature is `func(context.Context, Reader, Writer) error` — a compile-time guard against it being narrowed to `ReadWriter`. | P0 [IMPLEMENTED] |

---

## 2. Error codes in `internal/errors`

**File:** `internal/errors/codes_test.go` (extending the existing suite)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 2.1 | `TestStorageCodes_AreDistinct` | Table-driven over every `Code`: no two constants share a value, and the storage codes occupy 17–24. Guards against a code being inserted mid-list, which would silently renumber the rest. | P0 [IMPLEMENTED] |
| 2.2 | `TestIsStaleVersion` | True for `CodeStaleVersion`; false for `CodeNotFound`, for another storage code, and for a plain error. The false-for-`CodeNotFound` case is the point: the two must never be interchangeable. | P0 [IMPLEMENTED] |
| 2.3 | `TestIsMultipleRecords` | True only for `CodeMultipleRecords`. | P0 [IMPLEMENTED] |
| 2.4 | `TestIsForeignKeyViolated` | True only for `CodeForeignKeyViolated`. | P0 [IMPLEMENTED] |
| 2.5 | `TestIsSerializationFailure` | True only for `CodeSerializationFailure`. | P0 [IMPLEMENTED] |
| 2.6 | `TestIsDeadlock` | True only for `CodeDeadlock`. | P0 [IMPLEMENTED] |
| 2.7 | `TestIsTicketNotFound` | True only for `CodeTicketNotFound`. | P0 [IMPLEMENTED] |
| 2.8 | `TestIsTicketAlreadyRedeemed` | True only for `CodeTicketAlreadyRedeemed`. | P0 [IMPLEMENTED] |
| 2.9 | `TestIsNotFound_IncludesTicketNotFound` | `CodeTicketNotFound` satisfies the aggregate `IsNotFound`, consistent with the other `*NotFound` variants. | P0 [IMPLEMENTED] |
| 2.10 | `TestIsNotFound_ExcludesStaleVersion` | `CodeStaleVersion` does **not** satisfy `IsNotFound`. The regression this guards is the exact defect v1 shipped. | P0 [IMPLEMENTED] |
| 2.11 | `TestIsConcurrencyConflict` | Table-driven: true for stale version, serialization failure, deadlock, ticket-already-redeemed; false for not-found, already-exists, invalid-argument, unavailable, data-loss, and a plain error. | P0 [IMPLEMENTED] |
| 2.12 | `TestGRPCCode_StorageCodes` | Table-driven: the four conflict codes → `codes.Aborted`; `CodeForeignKeyViolated` → `codes.FailedPrecondition`; `CodeTicketNotFound` → `codes.NotFound`; `CodeMultipleRecords` → `codes.Internal`. | P0 [IMPLEMENTED] |
| 2.13 | `TestStorageCodePredicates_UnwrapThroughChain` | Each predicate still reports true when the error is wrapped by `errors.Wrap` two levels deep, so an `Op` chain never hides a meaning. | P0 [IMPLEMENTED] |
| 2.14 | `TestIsFailedRollback` | True only for `CodeFailedRollback`. | P2 [IMPLEMENTED] |
| 2.15 | `TestFailedRollback_CarriesBothCodes` | An error built by `newRollbackFailure` answers to `CodeFailedRollback` **and** to the code of the cause it wraps, both underlying errors stay reachable with `errors.Is`, and the cause still decides retryability. Two meanings on one error is the whole point: the undo may not have happened, *and* here is what went wrong. | P2 [IMPLEMENTED] |

---

## 3. Option resolution

**File:** `options_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 3.1 | `TestGetDefaultOptions` | Every documented default is present: idle conns 2, slow-query 200 ms, version column `"version"`, retry limit 3, `ConstBackoff{20ms}`, isolation `IsolationDefault`, domain `"global"`, lock mode `LockNone`. One assertion per constant, so a changed default names itself in the failure. | P0 [IMPLEMENTED] |
| 3.2 | `TestGetOpts_NoOptionsReturnsDefaults` | `getOpts()` equals `getDefaultOptions()`. | P0 [IMPLEMENTED] |
| 3.3 | `TestGetOpts_SkipsNilOptions` | `getOpts(nil, WithLimit(5), nil)` applies the limit and does not panic — callers may pass a conditionally-built option without a guard. | P0 [IMPLEMENTED] |
| 3.4 | `TestGetOpts_LastWriteWins` | `getOpts(WithLimit(5), WithLimit(9))` yields 9. Applying an option twice is not an error. | P0 [IMPLEMENTED] |
| 3.5 | `TestGetOpts_IndependentInvocations` | Two `getOpts` calls do not share slice or map backing: mutating `withFieldMasks` from one must not be visible in the other. | P0 [IMPLEMENTED] |
| 3.6 | `TestGetOptsFrom_InheritsBase` | Construction settings on the base (pool, breaker, slow-query, wrapper, key id) survive into a per-call option set that does not mention them. | P0 [IMPLEMENTED] |
| 3.7 | `TestGetOptsFrom_OverridesBase` | A per-call `WithOplogKeyID` / `WithQueryTimeout` overrides the base value, and the base struct itself is left unmodified — the handle's options are immutable after construction. | P0 [IMPLEMENTED] |
| 3.8 | `TestGetOptsFrom_DoesNotAliasBaseSlices` | Appending to a resolved set's slice field does not mutate the base's. The subtle aliasing bug a struct copy invites. | P0 [IMPLEMENTED] |

---

## 4. Option constructors

**File:** `options_test.go`

Each test resolves the option and asserts the corresponding field. Grouped
table-driven where the options are homogeneous; individual where the option has
structure or interacting fields.

### 4.1 Construction options (§8.1)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.1.1 | `TestConstructionOptions_SetFields` | Table-driven over `WithMaxOpenConns`, `WithMaxIdleConns`, `WithConnMaxLifetime`, `WithSlowQueryThreshold`, `WithQueryTimeout`, `WithOplogKeyID`: each sets its field and touches no other. Asserted by *building* the expected set — the defaults with the one field the option owns applied — and comparing the whole struct, so a field left unset and a field wrongly touched both fail the same comparison. | P0 [IMPLEMENTED] |
| 4.1.2 | `TestWithReadReplicas_StoresDialectors` | Stores all dialectors in order; called with no arguments it yields an empty, non-nil slice. | P0 [IMPLEMENTED] |
| 4.1.3 | `TestWithCircuitBreaker_StoresBreaker` | The `stubBreaker` is retrievable and identical. | P0 [IMPLEMENTED] |
| 4.1.4 | `TestWithDebug_SetsFlag` | Sets `withDebug`; unset by default. | P0 [IMPLEMENTED] |
| 4.1.5 | `TestWithOplogWrapper_StoresWrapper` | Stores the wrapper (an `aead` wrapper from go-kms-wrapping is enough). | P0 [IMPLEMENTED] |

### 4.2 Result-shaping options (§8.2)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.2.1 | `TestWithWhereClause_StoresClauseAndArgs` | Clause and args stored together; args preserved in order. | P0 [IMPLEMENTED] |
| 4.2.2 | `TestWithWhereClause_NoArgs` | A clause with no placeholders yields nil/empty args, not a nil-pointer hazard. | P0 [IMPLEMENTED] |
| 4.2.3 | `TestWithLimit_StoresLimit` | Stores n; zero means "no limit" and is indistinguishable from unset by design. | P0 [IMPLEMENTED] |
| 4.2.4 | `TestWithOrder_StoresOrder` | Stores the clause verbatim. | P0 [IMPLEMENTED] |
| 4.2.5 | `TestWithTableName_StoresName` | Stores the override. | P0 [IMPLEMENTED] |

### 4.3 Write-shaping options (§8.3)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.3.1 | `TestWithFieldMasks_StoresColumns` | Stores columns in order; variadic with no arguments yields empty. | P0 [IMPLEMENTED] |
| 4.3.2 | `TestWithNullPaths_StoresColumns` | Same for null paths. | P0 [IMPLEMENTED] |
| 4.3.3 | `TestWithVersion_StoresPointer` | Stores the caller's `*uint32` by reference — the layer must read the caller's current value at statement time, not a copy taken when the option was built. | P0 [IMPLEMENTED] |
| 4.3.4 | `TestWithVersionColumn_OverridesDefault` | Overrides `"version"`; absent, the default stands. | P0 [IMPLEMENTED] |
| 4.3.5 | `TestWithOnConflict_StoresSpec` | Columns, action and update columns round-trip; the stored value is a copy, so mutating the caller's struct afterwards does not change the resolved option. | P0 [IMPLEMENTED] |
| 4.3.6 | `TestWithLockForUpdate_StoresMode` | Table-driven over all five `LockMode` values. | P0 [IMPLEMENTED] |
| 4.3.7 | `TestWithReturnRowsAffected_StoresPointer` | Stores the caller's `*int64` by reference. | P0 [IMPLEMENTED] |

### 4.4 Hook options (§8.4)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.4.1 | `TestWithBeforeWrite_StoresHook` | The stored hook is invocable and is the one supplied (assert via a captured flag, since funcs are not comparable). | P0 [IMPLEMENTED] |
| 4.4.2 | `TestWithAfterWrite_StoresHook` | Same for the after hook. | P0 [IMPLEMENTED] |
| 4.4.3 | `TestWithVetForWrite_StoresValidator` | Same for the validator. | P0 [IMPLEMENTED] |
| 4.4.4 | `TestWithSkipVetForWrite_SetsFlag` | Sets the flag; unset by default. | P0 [IMPLEMENTED] |
| 4.4.5 | `TestWithHooksRetries_StoresBackoffAndLimit` | Stores the backoff and the limit; both are absent by default, and the default limit of 0 means "no retry" rather than "unset". | P2 [IMPLEMENTED] |

### 4.5 Transaction options (§8.5)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.5.1 | `TestWithRetryLimit_StoresLimit` | Stores n, including 0 (meaning "no retries"), which must be distinguishable from unset — a regression here silently restores the default. | P0 [IMPLEMENTED] |
| 4.5.2 | `TestWithBackoff_StoresStrategy` | Replaces the default `ConstBackoff`. | P0 [IMPLEMENTED] |
| 4.5.3 | `TestWithRetryable_StoresClassifier` | Stored classifier is the one used by `isRetryable`. | P0 [IMPLEMENTED] |
| 4.5.4 | `TestWithTxIsolation_StoresLevel` | Table-driven over all five levels. | P0 [IMPLEMENTED] |
| 4.5.5 | `TestWithReadOnly_SetsFlag` | Sets the flag. | P0 [IMPLEMENTED] |
| 4.5.6 | `TestWithNestedTransaction_SetsFlag` | Sets the flag. | P0 [IMPLEMENTED] |

### 4.6 Routing options (§8.6)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.6.1 | `TestWithPrimary_SetsFlag` | Sets the flag. | P0 [IMPLEMENTED] |
| 4.6.2 | `TestWithLSNWait_StoresLSNAndTimeout` | Stores LSN, timeout, and the "requested" flag — so an empty LSN string is still distinguishable from "not requested". | P0 [IMPLEMENTED] |

### 4.7 Audit options (§8.7)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.7.1 | `TestWithDomain_OverridesDefault` | Overrides `"global"`; absent, the default stands. | P0 [IMPLEMENTED] |
| 4.7.2 | `TestWithOperation_StoresPointer` | Stores the caller's `*oplog.Operation` by reference, since the layer fills it in place. | P0 [IMPLEMENTED] |
| 4.7.3 | `TestWithOplog_SetsFlag` | Sets the flag. | P0 [IMPLEMENTED] |
| 4.7.4 | `TestWithOplogMetadata_StoresMap` | Stores the map; a nil map is stored as nil, not as an empty map. | P0 [IMPLEMENTED] |

### 4.8 Schema options (§8.8)

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.8.1 | `TestWithMigrationLock_StoresKeyAndFlag` | Stores the key and the "set" flag, so lock key 0 is a legitimate key rather than "unset". | P0 [IMPLEMENTED] |
| 4.8.2 | `TestWithPreMigrationHook_StoresHook` | Stored hook is invocable. | P0 [IMPLEMENTED] |

### 4.9 Incompatible combinations, and the general no-op rule

Two different rules are in play here, and the tests below are split accordingly.

**Incompatible options** are combinations the layer actively rejects with
`CodeInvalidArgument` — never a silent precedence rule. These are written against
the operation, not against `getOpts`, because resolution itself is not where
validation belongs.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.9.1 | `TestUpdate_FieldMasksAndNullPathsOverlap_InvalidArgument` | A column named in both `WithFieldMasks` and `WithNullPaths` fails with `CodeInvalidArgument`, and no row is modified. | P1 [IMPLEMENTED] |
| 4.9.2 | `TestWrite_OplogAndOperationTogether_InvalidArgument` | `WithOplog` with `WithOperation` fails on Create, Update, Delete and DeleteWhere (subtests). | P3 |
| 4.9.3 | `TestWrite_OplogWithoutWrapper_InvalidArgument` | `WithOplog` on a handle with no `WithOplogWrapper` fails rather than writing a plaintext payload. | P3 |
| 4.9.4 | `TestOnConflict_DoUpdateWithoutColumns_InvalidArgument` | `ConflictDoUpdate` with empty `UpdateColumns` is rejected. | P1 [IMPLEMENTED] |
| 4.9.5 | `TestWrite_OplogAndBeforeWriteTogether_InvalidArgument` | `WithOplog` with `WithBeforeWrite` fails on Create, Update and Delete (subtests) — `WithOplog` is itself a fixed pair of hooks and cannot be mixed with a caller-supplied one. | P3 |
| 4.9.6 | `TestWrite_OplogAndAfterWriteTogether_InvalidArgument` | `WithOplog` with `WithAfterWrite` fails on Create, Update and Delete (subtests). | P3 |

**Unsupported options are silently ignored**, not rejected: only combinations of
mutually incompatible options are errors. The tests below demonstrate the no-op
rule with concrete, meaningful cases rather than exhaustively enumerating every
option/method pair that does not apply (see
[Limitations and future considerations](#limitations-and-future-considerations)
for what that broader sweep would cover).

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 4.9.7 | `TestVersionColumnWithoutVersion_IsIgnored` | `WithVersionColumn` alone changes nothing — documented as having effect only with `WithVersion`, and that must be true rather than accidentally guarding on a zero value. | P1 [IMPLEMENTED] |

---

## 5. Error translation

**File:** `errors_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 5.1 | `TestWrapErrorIfNotNil_Nil` | `wrapErrorIfNotNil(ctx, op, dbName, nil)` returns nil. Every method funnels through it, so a non-nil return here would turn every success into a failure. | P0 [IMPLEMENTED] |
| 5.2 | `TestWrapError_GORMSentinels` | Table-driven: `ErrRecordNotFound`→`CodeNotFound`, `ErrDuplicatedKey`→`CodeAlreadyExists`, `ErrForeignKeyViolated`→`CodeForeignKeyViolated`, `ErrInvalidData`/`ErrPrimaryKeyRequired`/`ErrModelValueRequired`/`ErrInvalidField`→`CodeInvalidArgument`. | P0 [IMPLEMENTED] |
| 5.3 | `TestWrapError_UnknownError_CodeInternal` | A plain `errors.New("boom")` becomes `CodeInternal`. | P0 [IMPLEMENTED] |
| 5.4 | `TestWrapError_PreservesExistingCode` | An `*errors.Error` with `CodeUnauthenticated` keeps that code — a meaning assigned deeper in the layer is never overwritten by a shallower wrap. | P0 [IMPLEMENTED] |
| 5.5 | `TestWrapError_ExtendsOpChain` | The returned error's `Op` is the passed op and the original is reachable via `Unwrap`, so the chain reads like a call stack. | P0 [IMPLEMENTED] |
| 5.6 | `TestWrapError_PreservesWrappedSentinel` | `stderrors.Is(wrapped, gorm.ErrRecordNotFound)` still holds — translation adds meaning, it does not sever the cause. | P0 [IMPLEMENTED] |
| 5.7 | `TestWrapError_NeverProducesStaleVersion` | No driver or GORM input produces `CodeStaleVersion`. It is not recognizable from a driver error, and only the write path may assign it. Inputs are grouped by dialect, since classification is dialect-scoped: PostgreSQL SQLSTATEs classified under `DBNameSQLite` would never reach the SQLSTATE path, and the case would pass without asking its question. | P0 [IMPLEMENTED] |
| 5.7b | `TestClassifyDriverError_DialectScoped` | A dialect's vocabulary is read only for that dialect: a SQLite `BUSY` is `CodeUnknown` under `DBNamePostgres`, a `40001` is `CodeUnknown` under `DBNameSQLite`, and `DBNameUnknown` reads neither — while dialect-free conditions (GORM sentinels, context cancellation) still classify under every name. The cross-dialect false positive this prevents is not benign: a serialization failure is retryable, so a misread would end in a retry loop rather than an error. | P0 [IMPLEMENTED] |
| 5.8 | `TestClassifyDriverError_SQLiteBusy` | SQLite primary result code 5 (`BUSY`) → `CodeSerializationFailure`. This equivalence with PostgreSQL's `40001` is what lets the retry loop be tested without a server. Driven twice: a fabricated `sqlite3.Error` pins the mapping, and a *real* `BUSY` — provoked with a second writer against a held write lock — pins the assumption it rests on, that the driver's own error type reaches the layer with its code intact. | P0 [IMPLEMENTED] |
| 5.9 | `TestClassifyDriverError_SQLiteLocked` | SQLite primary result code 6 (`LOCKED`) → `CodeSerializationFailure`. Fabricated only: `LOCKED` is table-level contention and needs shared-cache mode, which the layer never opens. | P0 [IMPLEMENTED] |
| 5.9b | `TestClassifyDriverError_LockedMessageWithoutCode` | The message alone does **not** classify: an error whose text merely contains "database is locked", carrying no result code, is `CodeUnknown`. Classification reads the driver's code, so a phrase appearing in any dialect's — or an application's — error text cannot masquerade as a retryable serialization failure. | P0 [IMPLEMENTED] |
| 5.10 | `TestClassifyDriverError_Unrecognized` | A non-driver error yields `CodeUnknown`, so `wrapErrorIfNotNil` falls back to `CodeInternal`. | P0 [IMPLEMENTED] |
| 5.11 | `TestClassifyDriverError_PostgresSQLSTATE` **[PG]** | Table-driven over `23505`→`CodeAlreadyExists`, `23503`→`CodeForeignKeyViolated`, `40001`→`CodeSerializationFailure`, `40P01`→`CodeDeadlock`, `57P01`/`08006`→`CodeUnavailable`, `53100`→`CodeDataLoss`, classified under `DBNamePostgres`. Uses fabricated `*pgconn.PgError` values, so it needs the driver but not a live server. | P0 [IMPLEMENTED] |
| 5.12 | `TestWrapError_ConnectionRefused` | A dialled-but-refused connection error → `CodeUnavailable`. | P0 [IMPLEMENTED] |
| 5.13 | `TestWrapError_ContextCanceled` | A cancelled context is surfaced as cancellation, not swallowed into `CodeInternal` — the caller's deadline must remain visible. | P0 [IMPLEMENTED] |
| 5.14 | `TestWrapError_ContextDeadlineExceeded` | Deadline exceeded → `CodeUnavailable`, with the cause reachable. | P0 [IMPLEMENTED] |

---

## 6. Retry classification

**File:** `errors_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 6.1 | `TestDefaultRetryable_RetriesConflicts` | True for `CodeStaleVersion`, `CodeSerializationFailure`, `CodeDeadlock`, `CodeTicketAlreadyRedeemed`. | P0 [IMPLEMENTED] |
| 6.2 | `TestDefaultRetryable_RejectsTerminal` | False for `CodeNotFound`, `CodeAlreadyExists`, `CodeInvalidArgument`, `CodeDataLoss`, `CodeNotImplemented` and a plain error. | P0 [IMPLEMENTED] |
| 6.3 | `TestDefaultRetryable_RejectsUnavailable` | False for `CodeUnavailable`. Retrying a connection failure inside the same loop is how a local outage becomes a retry storm; this is a deliberate choice worth pinning. | P0 [IMPLEMENTED] |
| 6.4 | `TestDefaultRetryable_Nil` | False for a nil error. | P0 [IMPLEMENTED] |
| 6.5 | `TestIsRetryable_UsesCallerClassifier` | With `WithRetryable`, the caller's function decides — including retrying something the default rejects. | P0 [IMPLEMENTED] |
| 6.6 | `TestIsRetryable_CallerClassifierCanRefuseDefault` | A caller classifier returning false for `CodeDeadlock` is honoured; the layer never ORs its default in. | P0 [IMPLEMENTED] |
| 6.7 | `TestIsRetryable_FallsBackToDefault` | With no `WithRetryable`, `defaultRetryable` applies. | P0 [IMPLEMENTED] |
| 6.8 | `TestIsRetryable_NilError` | False regardless of classifier, without invoking it. | P0 [IMPLEMENTED] |

---

## 7. Backoff

**File:** `tx_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 7.1 | `TestConstBackoff_ConstantAcrossAttempts` | `Next` returns `Wait` for attempts 0, 1, 5, 100. | P0 [IMPLEMENTED] |
| 7.2 | `TestConstBackoff_ZeroWait` | A zero value returns 0 and does not panic. | P0 [IMPLEMENTED] |
| 7.3 | `TestExpBackoff_WithinCeiling` | For attempts 0–10 with `Base 10ms, Cap 500ms`, every sample lies in `[0, min(Cap, Base<<attempt)]`. Run each attempt many times, since jitter makes a single sample meaningless. | P1 [IMPLEMENTED] |
| 7.4 | `TestExpBackoff_NeverExceedsCap` | `Next(100)` with `Base 100ms, Cap 200ms` never exceeds the cap and never overflows to a negative duration — the shift is the trap here. | P1 [IMPLEMENTED] |
| 7.5 | `TestExpBackoff_CeilingGrows` | Over many samples per attempt, the observed maximum is non-decreasing in the attempt number until it saturates at `Cap`. | P1 [IMPLEMENTED] |
| 7.6 | `TestExpBackoff_ZeroValueDefaults` | `ExpBackoff{}` applies `Base` 20 ms and `Cap` 1 s rather than returning 0 forever. | P1 [IMPLEMENTED] |
| 7.7 | `TestExpBackoff_ProducesJitter` | Repeated `Next(3)` calls yield more than one distinct value. Without this, a "backoff" that returns the ceiling every time passes every other test while providing no desynchronization at all. | P1 [IMPLEMENTED] |
| 7.8 | `TestExpBackoff_NonNegative` | No attempt value, including negative input, produces a negative duration. | P1 [IMPLEMENTED] |

---

## 8. Circuit breaker

**File:** `circuit_breaker_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 8.1 | `TestCircuitState_String` | Table-driven over the three states plus an out-of-range value → `"unknown"`. | P0 [IMPLEMENTED] |
| 8.2 | `TestStubBreaker_ClosedPassesThrough` | A sanity check on the helper: closed breaker calls `fn` and counts it. | P0 [IMPLEMENTED] |
| 8.3 | `TestBreaker_Closed_OperationProceeds` | With a closed breaker, `Create` inserts the row and `Execute` was called exactly once. | P5 |
| 8.4 | `TestBreaker_Open_ReturnsUnavailable` | With an open breaker, `Create` returns `CodeUnavailable`, `fn` was never invoked, and no row was inserted. | P5 |
| 8.5 | `TestBreaker_Open_PingFailsFast` | `Ping` returns `CodeUnavailable` without contacting the database. | P5 |
| 8.6 | `TestBreaker_WrapsEveryOperation` | Table-driven over all 13 `Reader`/`Writer` methods — `LookupByID`, `LookupWhere`, `FindWhere`, `Query`, `ScanRows`, `Create`, `Update`, `Delete`, `DeleteWhere`, `Exec`, `DoTx`, `AdvisoryLock`, `TryAdvisoryLock` — each increments the breaker's call count exactly once. Catches an operation added later without breaker wiring. | P5 |
| 8.7 | `TestBreaker_NotConfigured_NoOp` | With no breaker, every operation behaves identically. | P5 |
| 8.8 | `TestBreaker_FailurePropagates` | A failing operation returns its own error, not the breaker's, while still being recorded as a failure. | P5 |
| 8.9 | `TestBreaker_Open_HookedWriteOpensNoTransaction` | With an open breaker, a write carrying `WithBeforeWrite`/`WithAfterWrite` returns `CodeUnavailable`, the hook is never invoked, and no transaction is opened. §5 makes the breaker step 1, so an open circuit must not first `BEGIN` a transaction it will only roll back. | P5 |

---

## 9. Logger

**File:** `logger_test.go`

Uses `captureLogs`, which returns a buffer and a `*slog.Logger` writing into it,
and asserts on the JSON records. The logger is passed to the code under test with
`WithLogger` rather than installed as the slog default, so the cases do not
mutate process-wide state and can run in parallel with the rest of the suite.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 9.1 | `TestNewGORMLogger_Defaults` | Returns a non-nil logger at Warn level; `WithDebug` raises it to Info. | P0 [IMPLEMENTED] |
| 9.2 | `TestGORMLogger_LogMode_ReturnsCopy` | Returns a new logger at the requested level and leaves the receiver's level unchanged. GORM derives a session logger this way, so mutating the receiver would leak one session's verbosity everywhere. | P0 [IMPLEMENTED] |
| 9.3 | `TestGORMLogger_Trace_SlowQuery_LogsWarn` | A statement whose elapsed time exceeds the threshold emits exactly one Warn record with message `LogMsgSlowQuery`, the SQL, the elapsed duration and the rows-affected count. | P0 [IMPLEMENTED] |
| 9.4 | `TestGORMLogger_Trace_Error_LogsError` | A non-nil error emits exactly one Error record with `LogMsgQueryError` and the error text — even when the statement was fast. | P0 [IMPLEMENTED] |
| 9.5 | `TestGORMLogger_Trace_Normal_LogsDebug` | A fast successful statement emits exactly one Debug record with `LogMsgQuery`. | P0 [IMPLEMENTED] |
| 9.6 | `TestGORMLogger_Trace_SlowAndError_LogsErrorOnly` | A slow *and* failing statement produces one record, not two. Pins the classification precedence. | P0 [IMPLEMENTED] |
| 9.7 | `TestGORMLogger_Trace_PropagatesContextAttrs` | Attributes carried on the context reach the emitted record — the reason `Trace` takes a ctx at all. | P0 [IMPLEMENTED] |
| 9.8 | `TestGORMLogger_Trace_NeverPanics` | Table-driven over a nil `fc`, an `fc` returning empty SQL, and a zero `begin`: no panic. `Trace` runs on the statement path, where a logging failure must not become a query failure. | P0 [IMPLEMENTED] |
| 9.9 | `TestGORMLogger_InfoWarnError_Emit` | Each forwards to the matching slog level with the message intact. | P0 [IMPLEMENTED] |
| 9.10 | `TestGORMLogger_Debug_LogsStatementText` | With `WithDebug`, a normal statement's text is present in the output; without it, it is not emitted above Debug level. | P0 [IMPLEMENTED] |

---

## 10. `DB` construction and lifecycle

**File:** `db_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 10.1 | `TestNew_Success` | Returns a non-nil `*DB` and no error against a valid SQLite dialector. | P0 [IMPLEMENTED] |
| 10.2 | `TestNew_PingsBeforeReturning` | The returned handle is live: `Ping` succeeds immediately, with no additional setup. | P0 [IMPLEMENTED] |
| 10.3 | `TestNew_UnreachableTarget_Unavailable` | An undialable dialector yields `CodeUnavailable` and a nil `*DB`, so a caller can never hold a dead handle. | P0 [IMPLEMENTED] |
| 10.4 | `TestNew_ResolvesOptions` | Construction options land on `db.opts`: pool sizes, lifetime, slow-query threshold, query timeout, key id. White-box field reads. | P0 [IMPLEMENTED] |
| 10.5 | `TestNew_AppliesPoolConfiguration` | The settings reach `sql.DB`: `Stats().MaxOpenConnections` matches `WithMaxOpenConns`. Asserting the option struct alone would not catch a value that is resolved and then never applied. | P0 [IMPLEMENTED] |
| 10.6 | `TestNew_NilDialector_InvalidArgument` | A nil dialector is rejected with `CodeInvalidArgument`, not a panic. | P0 [IMPLEMENTED] |
| 10.7 | `TestNewDB_WrapsHandle` | `newDB` stores the handle and options without opening a connection or touching pool configuration. | P0 [IMPLEMENTED] |
| 10.8 | `TestDB_Ping_Healthy` | Returns nil on a live connection. | P0 [IMPLEMENTED] |
| 10.9 | `TestDB_Close_ReleasesConnections` | `Close` succeeds and a subsequent `Ping` fails. | P0 [IMPLEMENTED] |
| 10.10 | `TestDB_Close_Idempotent` | A second `Close` does not panic. | P0 [IMPLEMENTED] |
| 10.11 | `TestDB_OperationAfterClose_Unavailable` | A read after `Close` returns `CodeUnavailable`, not `CodeInternal` — the distinction a caller acts on. | P0 [IMPLEMENTED] |
| 10.12 | `TestDB_Escape_InvokesFn` | `fn` is called exactly once with a non-nil `*gorm.DB` and the resolved options. | P0 [IMPLEMENTED] |
| 10.13 | `TestDB_Escape_PropagatesError` | A sentinel error from `fn` is returned and remains matchable with `errors.Is`. | P0 [IMPLEMENTED] |
| 10.14 | `TestDB_Escape_HandleIsUsable` | A query issued on the escaped handle returns real rows, confirming it is the live handle rather than a fresh session. | P0 [IMPLEMENTED] |
| 10.15 | `TestDB_IsTx_FalseOutsideTransaction` | A plain handle reports false. | P0 [IMPLEMENTED] |
| 10.16 | `TestDB_Now_OutsideTransaction` | Returns a time within a small window of `time.Now().UTC()`. | P2 [IMPLEMENTED] |
| 10.17 | `TestNew_WithReadReplicas_RegistersResolver` **[PG]** | With replicas configured, a read is served by a replica and a write by the primary. | P5 |
| 10.18 | `TestOpen_Success` | A valid DSN yields a live handle carrying the dialect it was opened for — the value error classification reads. Driven over both dialects; the PostgreSQL subtest skips unless `POSTGRES=1`. | P0 [IMPLEMENTED] |
| 10.18b | `TestOpen_InvalidDSN_Fails` | An unusable DSN — a directory for SQLite, a closed port for PostgreSQL — fails with a nil handle, so a caller can never hold a dead one. Runs on both dialects without a server. | P0 [IMPLEMENTED] |
| 10.19 | `TestOpen_UnknownDBName_InvalidArgument` | `DBNameUnknown`, and any out-of-range or negative `DBName`, is refused with `CodeInvalidArgument` and a nil handle rather than defaulting to a dialect the caller did not ask for. | P0 [IMPLEMENTED] |
| 10.20 | `TestOpen_ResolvesOptions` | Construction options survive the extra hop through `Open` and land on the returned handle's `opts`: pool sizes, lifetime, slow-query threshold, query timeout, key id. The counterpart of 10.4, over both dialects. | P0 [IMPLEMENTED] |
| 10.21 | `TestOpen_AppliesPoolConfiguration` | The pool settings reach `sql.DB` through `Open`, not merely `db.opts`. The counterpart of 10.5, over both dialects. | P0 [IMPLEMENTED] |
| 10.22 | `TestNew_InstallsLogger` | A query issued through a `DB` built by `New` — called directly with a dialector, not through `Open` — produces a record, proving the logger is actually wired into the GORM config rather than merely constructed. Lives with the other construction cases in `db_test.go`; it is about what `New` installs, not about the logger's own behaviour. | P0 [IMPLEMENTED] |

---

## 11. `DB` read path

**File:** `db_test.go`

### 11.1 `LookupByID`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 11.1.1 | `TestLookupByID_Found` | Seeded row is returned with every field intact. | P0 [IMPLEMENTED] |
| 11.1.2 | `TestLookupByID_NotFound` | An unknown id yields `errors.IsNotFound`. | P0 [IMPLEMENTED] |
| 11.1.3 | `TestLookupByID_EmptyID_InvalidArgument` | An empty id is rejected rather than matching an arbitrary row. | P0 [IMPLEMENTED] |
| 11.1.4 | `TestLookupByID_NonPointerDest_InvalidArgument` | A non-pointer destination is rejected. | P0 [IMPLEMENTED] |
| 11.1.5 | `TestLookupByID_WithWhereClause_Match` | An extra predicate that the row satisfies still returns it. | P0 [IMPLEMENTED] |
| 11.1.6 | `TestLookupByID_WithWhereClause_Excludes` | A predicate the row fails yields not-found. | P0 [IMPLEMENTED] |
| 11.1.7 | `TestLookupByID_WithTableName` | Reads from an alternate table with the same shape, ignoring the model's own. | P0 [IMPLEMENTED] |
| 11.1.8 | `TestLookupByID_WithQueryTimeout` | A statement exceeding the deadline returns `CodeUnavailable` with the cause reachable. | P5 |
| 11.1.9 | `TestLookupByID_ContextCancelled` | A cancelled context aborts and surfaces cancellation. | P0 [IMPLEMENTED] |

### 11.2 `LookupWhere`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 11.2.1 | `TestLookupWhere_SingleMatch` | Returns the one matching row. | P6 |
| 11.2.2 | `TestLookupWhere_NoMatch_NotFound` | `errors.IsNotFound`. | P6 |
| 11.2.3 | `TestLookupWhere_MultipleMatches_MultipleRecords` | Two matching rows yield `CodeMultipleRecords` — never a silent "first wins". | P6 |
| 11.2.4 | `TestLookupWhere_ArgsAreParameterized` | An arg containing `' OR 1=1 --` is bound, not interpolated: the lookup returns not-found. | P6 |
| 11.2.5 | `TestLookupWhere_WithTableName` | Honours the table override. | P6 |

### 11.3 `FindWhere`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 11.3.1 | `TestFindWhere_ReturnsMatching` | Three seeded rows, two names: filtering returns exactly the two expected. | P0 [IMPLEMENTED] |
| 11.3.2 | `TestFindWhere_EmptyResultIsNotError` | No match yields a nil error and a zero-length slice, not not-found. | P0 [IMPLEMENTED] |
| 11.3.3 | `TestFindWhere_NoFilter` | `"1 = 1"` returns every row. | P0 [IMPLEMENTED] |
| 11.3.4 | `TestFindWhere_NonSlicePointerDest_InvalidArgument` | A non-slice destination is rejected. | P0 [IMPLEMENTED] |
| 11.3.5 | `TestFindWhere_WithLimit` | Returns at most n rows. | P6 |
| 11.3.6 | `TestFindWhere_WithOrder` | Rows arrive in the requested order; the reverse order sorts the other way. | P6 |
| 11.3.7 | `TestFindWhere_WithLimitAndOrder` | Combined, they page deterministically: two disjoint pages cover the set exactly once. | P6 |
| 11.3.8 | `TestFindWhere_ArgsAreParameterized` | Injection attempt is bound, not interpolated. | P0 [IMPLEMENTED] |
| 11.3.9 | `TestFindWhere_ResetsDestSlice` | A pre-populated destination slice is replaced, not appended to. | P0 [IMPLEMENTED] |
| 11.3.10 | `TestFindWhere_WithLockForUpdate` **[PG]** | Emits `FOR UPDATE`; `LockForUpdateSkipLocked` omits rows locked by a concurrent transaction rather than blocking. | P6 |

### 11.4 `Query` / `ScanRows`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 11.4.1 | `TestQuery_ScansIntoStruct` | Raw SELECT into a struct pointer. | P6 |
| 11.4.2 | `TestQuery_ScansIntoSlice` | Raw SELECT into a slice pointer. | P6 |
| 11.4.3 | `TestQuery_ArgsAreParameterized` | Args are bound. | P6 |
| 11.4.4 | `TestQuery_InvalidSQL_Internal` | Malformed SQL surfaces as an error, not a panic. | P6 |
| 11.4.5 | `TestScanRows_IteratesAllRows` | The callback sees every row exactly once, in order. | P6 |
| 11.4.6 | `TestScanRows_CallbackErrorAborts` | An error from the callback stops iteration and is returned. | P6 |
| 11.4.7 | `TestScanRows_ClosesCursor` | After return, the connection is reusable — proving the cursor was closed even on the error path. | P6 |
| 11.4.8 | `TestScanRows_EmptyResult` | The callback is never invoked and no error is returned. | P6 |

---

## 12. `DB` write path

**File:** `db_test.go`

### 12.1 `Create`

All testcases for `Create` must run with a single value and an array of values. 

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 12.1.1 | `TestCreate_InsertsRow` | The row exists afterwards with matching fields (asserted with raw GORM). | P0 [IMPLEMENTED] |
| 12.1.2 | `TestCreate_DuplicateKey_AlreadyExists` | A second insert of the same primary key yields `errors.IsAlreadyExists`. | P0 [IMPLEMENTED] |
| 12.1.3 | `TestCreate_NilValue_InvalidArgument` | Rejected without a panic. | P0 [IMPLEMENTED] |
| 12.1.4 | `TestCreate_WithTableName` | The row lands in the alternate table and the model's own table stays empty. | P0 [IMPLEMENTED] |
| 12.1.5 | `TestCreate_VetForWrite_Rejects` | A `User` with an empty name is rejected with an error and no row is inserted. | P0 [IMPLEMENTED] |
| 12.1.6 | `TestCreate_VetForWrite_ReceivesOpCreate` | The model's validator is invoked with `core.OpCreate`. | P2 [IMPLEMENTED] |
| 12.1.7 | `TestCreate_ModelWithoutValidator_Succeeds` | A `Role`, which implements no validator, inserts normally. | P0 [IMPLEMENTED] |
| 12.1.8 | `TestCreate_WithSkipVetForWrite` | An `alwaysInvalidUser` fails without the option and succeeds with it. | P2 [IMPLEMENTED] |
| 12.1.9 | `TestCreate_WithVetForWrite_CallerValidator` | The caller's validator runs and can reject. | P2 [IMPLEMENTED] |
| 12.1.10 | `TestCreate_BothValidatorsRun` | Model validator then caller validator, in that order, both invoked when both pass. | P2 [IMPLEMENTED] |
| 12.1.11 | `TestCreate_WithReturnRowsAffected` | Reports 1 on success. | P1 [IMPLEMENTED] |
| 12.1.12 | `TestCreate_WithOnConflict_DoNothing` | A duplicate insert succeeds, reports 0 rows affected, and leaves the original row unchanged. Run against both conflict targets a repository uses: the primary key, and a composite unique index. | P1 [IMPLEMENTED] |
| 12.1.13 | `TestCreate_WithOnConflict_DoUpdate` | A duplicate insert updates the named columns and no others. Same two conflict targets as 12.1.12. | P1 [IMPLEMENTED] |
| 12.1.14 | `TestCreate_HookOrder` | With all hooks registered on a successful insert, the recorded order is before → vet → statement → after. | P2 [IMPLEMENTED] |
| 12.1.15 | `TestCreate_SetsCreateAndUpdateTimeConsistently` | Creates rows one after the other (with multiple calls to Create()), checks that every row has "create_time" and "update_time" set and equal, and verifies that the timestamps follow creation order. | P1 [IMPLEMENTED] |
| 12.1.16 | `TestCreate_Oplogs` **TBD** | Testsuites for creating with oplogs | P3 |
| 12.1.17 | `TestCreate_WithHook_SharesTransactionTimestamp` | A `Create` carrying a write hook, issued outside any caller transaction, runs in a transaction the layer opens itself: the created row and a row the hook writes share one `create_time`, and the row's `create_time` equals its `update_time`. Guards the case where the statement takes its timestamp from the enclosing handle instead of the transaction's. | P2 [IMPLEMENTED] |
| 12.1.18 | `TestCreate_WithHook_ErrorRollsBackAllWrite` | The before-write hook creates a row, the statement inserts a row (failing on a duplicate primary key), and the after-write hook creates another row. Four subtests: a failure in the before-write hook, in the statement, and in the after-write hook each leave **none** of the three effects behind — including the hooks' own rows, so a rollback that spared them would be caught; when all three succeed, all three effects are visible. Each hook writes its row *before* returning its error, so the rollback has something of the hook's own to undo. | P2 [IMPLEMENTED] |


### 12.2 `Update`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 12.2.1 | `TestUpdate_ModifiesRow` | The changed field is persisted (including zero-valued fields). The test must verifies that fields having a zero-value are effectively set to the zero-value. | P0 [IMPLEMENTED] |
| 12.2.2 | `TestUpdate_UnknownKey_NotFound` | `errors.IsNotFound`. | P0 [IMPLEMENTED] |
| 12.2.3 | `TestUpdate_WithFieldMasks_RestrictsColumns` | Only the masked column changes; a second modified field is left untouched. | P1 [IMPLEMENTED] |
| 12.2.4 | `TestUpdate_WithFieldMasks_WritesZeroValues` | A masked column set to `""`/`0`/`false` **is** written. This is the whole point of the field mask, and the case GORM gets wrong by default. | P1 [IMPLEMENTED] |
| 12.2.5 | `TestUpdate_WithNullPaths_SetsNull` | The named column becomes NULL. | P1 [IMPLEMENTED] |
| 12.2.6 | `TestUpdate_WithFieldMasksAndNullPaths_Disjoint` | Disjoint sets both apply in one statement. | P1 [IMPLEMENTED] |
| 12.2.7 | `TestUpdate_WithVersion_Matching` | A matching current version updates the row and increments the version column. | P1 [IMPLEMENTED] |
| 12.2.8 | `TestUpdate_WithVersion_Stale_StaleVersion` | A stale version yields `errors.IsStaleVersion` — **not** `IsNotFound` — and leaves the row untouched. Most important write-path assertion. | P1 [IMPLEMENTED] |
| 12.2.9 | `TestUpdate_WithVersion_MissingRow_StaleVersion` | A version guard against a non-existent key **also** yields `errors.IsStaleVersion`, not `IsNotFound`: the code is determined by whether `WithVersion` was supplied, not by why the statement affected zero rows. A single `UPDATE ... WHERE id = ? AND version = ?` cannot distinguish "no such id" from "id exists, version stale" from rows-affected alone, and the layer does not spend an extra query to do so. | P1 [IMPLEMENTED] |
| 12.2.10 | `TestUpdate_WithVersionColumn_Custom` | The guard applies to the named column instead of `version`. Define a custom model with a different version column. | P1 [IMPLEMENTED] |
| 12.2.11 | `TestUpdate_WithVersion_RowsAffected` | 1 on success, 0 on a stale guard. | P1 [IMPLEMENTED] |
| 12.2.12 | `TestUpdate_WithWhereClause_Guard` | An arbitrary guard predicate that fails leaves the row unchanged. | P1 [IMPLEMENTED] |
| 12.2.13 | `TestUpdate_VetForWrite_ReceivesOpUpdate` | The validator sees `core.OpUpdate`. | P2 [IMPLEMENTED] |
| 12.2.14 | `TestUpdate_ConcurrentVersionGuard_OneWinner` | Two goroutines read the same version and update concurrently: exactly one succeeds, the other gets `IsStaleVersion`. Run with `-race`. | P1 [IMPLEMENTED] |
| 12.2.15 | `TestUpdate_ArrayOfValues_Fails` | Supplying an array of values to `Update` should fail with `errors.IsInvalidArgument`. | P1 [IMPLEMENTED] |
| 12.2.16 | `TestUpdate_WithHook_SharesTransactionTimestamp` | An `Update` carrying a write hook, issued outside any caller transaction, runs in a transaction the layer opens itself: the updated row's `update_time` equals the `create_time` of a row the hook writes. The `Update` counterpart of 12.1.17. | P2 [IMPLEMENTED] |
| 12.2.17 | `TestUpdate_WithHook_ErrorRollsBackAllWrite` | The before-write hook creates a row, the statement updates a row (failing on a stale version guard), and the after-write hook creates another row. Four subtests: a failure in the before-write hook, in the statement, and in the after-write hook each leave **none** of the three effects behind — including the hooks' own rows, so a rollback that spared them would be caught; when all three succeed, all three effects are visible. Each hook writes its row *before* returning its error, so the rollback has something of the hook's own to undo. | P2 [IMPLEMENTED] |
| 12.2.18 | `TestUpdate_MissingPrimaryKey_Fails` | Supplying a value with no primary set must fail | P1 [IMPLEMENTED] |

### 12.3 `Delete` / `DeleteWhere`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 12.3.1 | `TestDelete_RemovesRow` | The row is gone afterwards. | P0 [IMPLEMENTED] |
| 12.3.2 | `TestDelete_UnknownKey_NotFound` | `errors.IsNotFound`. | P0 [IMPLEMENTED] |
| 12.3.3 | `TestDelete_WithVersion_Stale_StaleVersion` | A stale guard yields stale-version and the row survives. | P1 [IMPLEMENTED] |
| 12.3.4 | `TestDelete_WithVersion_MissingRow_StaleVersion` | A version guard against a non-existent key **also** yields stale-version, not not-found — the `Update` symmetry of 12.2.9: the code depends on whether `WithVersion` was supplied, not on why the row was unaffected. | P1 [IMPLEMENTED] |
| 12.3.5 | `TestDelete_WithVersionColumn_Custom` | The guard applies to the named column instead of `version`. | P1 [IMPLEMENTED] |
| 12.3.6 | `TestDelete_WithVersion_RowsAffected` | 1 on success, 0 on a stale guard. | P1 [IMPLEMENTED] |
| 12.3.7 | `TestDelete_VetForWrite_ReceivesOpDelete` | The validator sees `core.OpDelete`. | P2 [IMPLEMENTED] |
| 12.3.8 | `TestDeleteWhere_RemovesMatching` | Matching rows go, non-matching rows stay. | P0 [IMPLEMENTED] |
| 12.3.9 | `TestDeleteWhere_NoMatchIsNotError` | Zero rows deleted returns nil. | P0 [IMPLEMENTED] |
| 12.3.10 | `TestDeleteWhere_ReportsRowsAffected` | The count matches the number of matching rows. | P1 [IMPLEMENTED] |
| 12.3.11 | `TestDeleteWhere_IgnoresHooksAndValidation` | With before, after and vet hooks all registered (options `DeleteWhere` does not document as supported), none is invoked and the delete still succeeds — an instance of the general no-op rule (§4.9), not a `DeleteWhere`-specific carve-out. Holds inside a transaction as well, where the same options are *rejected* on `Create`/`Update`/`Delete` (12.4.11): an option a method does not support is ignored, never rejected. | P2 [IMPLEMENTED] |
| 12.3.12 | `TestDeleteWhere_ArgsAreParameterized` | An injection attempt in the args deletes nothing. | P0 [IMPLEMENTED] |
| 12.3.13 | `TestDeleteWhere_EmptyWhere_InvalidArgument` | An empty predicate is rejected rather than silently truncating the table. | P0 [IMPLEMENTED] |
| 12.3.14 | `TestDelete_WithHook_ErrorRollsBackAllWrite` | The before-write hook creates a row, the statement deletes a row (failing on a stale version guard), and the after-write hook creates another row. Four subtests: a failure in the before-write hook, in the statement, and in the after-write hook each leave **none** of the three effects behind — including the hooks' own rows, so a rollback that spared them would be caught; when all three succeed, all three effects are visible. Each hook writes its row *before* returning its error, so the rollback has something of the hook's own to undo. | P2 [IMPLEMENTED] |

### 12.4 Hooks

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 12.4.1 | `TestBeforeWrite_AbortsWrite` | A hook error fails the operation and no row is written. | P2 [IMPLEMENTED] |
| 12.4.2 | `TestBeforeWrite_ReceivesModelAndTxHandles` | The hook receives the model being written and non-nil Reader/Writer. | P2 [IMPLEMENTED] |
| 12.4.3 | `TestBeforeWrite_CanReadInTransaction` | A read issued from the hook sees the transaction's own uncommitted state. | P2 [IMPLEMENTED] |
| 12.4.4 | `TestAfterWrite_RunsOnSuccess` | Invoked exactly once after a successful write. | P2 [IMPLEMENTED] |
| 12.4.5 | `TestAfterWrite_NotRunOnFailure` | Not invoked when the statement or an earlier stage fails. | P2 [IMPLEMENTED] |
| 12.4.6 | `TestAfterWrite_CanWriteInSameTransaction` | A row written by the hook is visible after commit — the transactional-outbox property the hook exists for. | P2 [IMPLEMENTED] |
| 12.4.7 | `TestAfterWrite_ErrorRollsBackWrite` | A hook error rolls the parent write back: neither the row nor the hook's own write survives. | P2 [IMPLEMENTED] |
| 12.4.8 | `TestHooks_AppliedToAllSingleRowWrites` | Table-driven over Create, Update, Delete: both hooks fire for each. | P2 [IMPLEMENTED] |
| 12.4.9 | `TestHooks_NotRetriedByDefault` | Without `WithHooksRetries`, a hook returning a retryable error is invoked exactly once and the error surfaces: the layer opens the hooks' transaction for atomicity, never adopting a retry policy the caller did not ask for. | P2 [IMPLEMENTED] |
| 12.4.10 | `TestHooks_RetriedWithHooksRetries` | With `WithHooksRetries(backoff, limit)`, a hook failing with a retryable error is re-invoked up to the limit; a hook that fails once and then succeeds lets the write commit. Covers both hooks. | P2 [IMPLEMENTED] |
| 12.4.11 | `TestHooks_InsideTransaction_InvalidArgument` | Passing either hook to a write issued on a transaction-scoped handle fails with `CodeInvalidArgument`; the hook is never invoked and no row is written. Table-driven over Create, Update and Delete (§5). | P2 [IMPLEMENTED] |

### 12.5 `Exec`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 12.5.1 | `TestExec_ExecutesStatement` | A raw `INSERT` through `Exec` is visible afterwards via raw GORM. | P1 [IMPLEMENTED] |
| 12.5.2 | `TestExec_Update` | A raw `UPDATE` modifies the targeted row and no other. | P1 [IMPLEMENTED] |
| 12.5.3 | `TestExec_Delete` | A raw `DELETE` removes the targeted row. | P1 [IMPLEMENTED] |
| 12.5.4 | `TestExec_WithReturnRowsAffected` | Reports the number of rows the statement affected, for each of `INSERT`/`UPDATE`/`DELETE`. | P1 [IMPLEMENTED] |
| 12.5.5 | `TestExec_ArgsAreParameterized` | An injection attempt in the args is bound, not interpolated: the statement affects no unintended row. | P1 [IMPLEMENTED] |
| 12.5.6 | `TestExec_InvalidSQL_Error` | Malformed SQL surfaces as an error, not a panic. | P1 [IMPLEMENTED] |
| 12.5.7 | `TestExec_WithQueryTimeout` | A statement exceeding the deadline returns `CodeUnavailable` with the cause reachable. | P5 |
| 12.5.8 | `TestExec_ContextCancelled` | A cancelled context aborts and surfaces cancellation. | P1 [IMPLEMENTED] |

---

## 13. `DB` transactions

**File:** `db_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 13.1 | `TestDoTx_Commit` | A handler that creates a row returns nil and the row is visible outside. | P1 [IMPLEMENTED] |
| 13.2 | `TestDoTx_RollbackOnHandlerError` | The handler's error is returned and the row is not visible. | P1 [IMPLEMENTED] |
| 13.3 | `TestDoTx_MultipleWritesAtomic` | A `User` and a `Role` written together both appear on commit. | P1 [IMPLEMENTED] |
| 13.4 | `TestDoTx_MultipleWritesRollbackTogether` | On error, neither appears. | P1 [IMPLEMENTED] |
| 13.5 | `TestDoTx_HandlerSeesOwnWrites` | A read inside the handler sees a row written earlier in the same transaction. | P1 [IMPLEMENTED] |
| 13.6 | `TestDoTx_HandlerHandlesAreTransactionScoped` | `w.IsTx()` reports true inside the handler, while the handle `DoTx` was called on reports false both before and *after* the call — the transaction-scoped handle lives only for the duration of the transaction and never leaks its state back. `IsTx` is on `Writer`, not `Reader`, so the handler's `Reader` is not asked. | P2 [IMPLEMENTED] |
| 13.7 | `TestDoTx_HandlePanics_RollsBack` | A panic in the handler rolls back and does not leak an open transaction; the panic propagates. | P1 [IMPLEMENTED] |
| 13.8 | `TestDoTx_RetriesRetryableError` | A handler failing once with a retryable error then succeeding is called exactly twice and returns nil. | P1 [IMPLEMENTED] |
| 13.9 | `TestDoTx_DoesNotRetryTerminalError` | A handler failing with `CodeInvalidArgument` is called exactly once. | P1 [IMPLEMENTED] |
| 13.10 | `TestDoTx_ExhaustsRetryLimit` | With `WithRetryLimit(2)` and an always-retryable error, the handler runs 3 times and the result is `CodeUnavailable` with the cause reachable via `errors.Is`. | P1 [IMPLEMENTED] |
| 13.11 | `TestDoTx_RetryLimitZero` | `WithRetryLimit(0)` runs the handler exactly once. | P1 [IMPLEMENTED] |
| 13.12 | `TestDoTx_UsesBackoffBetweenAttempts` | With a `stubBackoff`, the recorded attempt numbers are 0, 1, 2 — one call per retry, zero-indexed. | P1 [IMPLEMENTED] |
| 13.13 | `TestDoTx_ContextCancelledDuringRetry` | Cancelling after the first attempt stops the loop and surfaces cancellation; the handler is not called again. | P1 [IMPLEMENTED] |
| 13.14 | `TestDoTx_WithRetryable_CustomClassifier` | A caller classifier makes a normally-terminal error retryable. | P1 [IMPLEMENTED] |
| 13.15 | `TestDoTx_RollsBackBetweenRetries` | A row written during a failed attempt is not visible to the next attempt — each retry starts from a clean transaction. | P1 [IMPLEMENTED] |
| 13.16 | `TestDoTx_Nested_JoinsOuterByDefault` | An inner `DoTx` on a tx-scoped handle issues no BEGIN/COMMIT: an inner error rolls the whole outer unit of work back. | P2 [IMPLEMENTED] |
| 13.17 | `TestDoTx_Nested_JoinDoesNotRetry` | A joined inner `DoTx` never retries, even with a retryable error and a generous retry limit. | P2 [IMPLEMENTED] |
| 13.18 | `TestDoTx_Nested_WithNestedTransaction_InnerFailureIsRecoverable` | With `WithNestedTransaction`, an inner failure rolls back only the inner writes; the outer transaction commits its own. | P2 [IMPLEMENTED] |
| 13.19 | `TestDoTx_Nested_WithNestedTransaction_SuccessCommitsWithOuter` | A successful nested transaction's writes are visible after the outer commit, and vanish if the outer rolls back. | P2 [IMPLEMENTED] |
| 13.20 | `TestDoTx_WithNestedTransaction_OutsideTransaction_NoEffect` | On a non-tx handle the option changes nothing: a normal transaction is opened. | P2 [IMPLEMENTED] |
| 13.21 | `TestDoTx_WithReadOnly_RejectsWrites` | A write inside a read-only transaction fails. Must check all write-methods. | P2 [IMPLEMENTED] |
| 13.22 | `TestDoTx_WithTxIsolation_Applied` **[PG]** | The requested level is in effect (`SHOW transaction_isolation`) and is set before the first statement. | P2 [IMPLEMENTED] |
| 13.23 | `TestDoTx_Serializable_RetriesOn40001` **[PG]** | Two concurrent serializable transactions produce a 40001 that the loop retries to success. | P2 [IMPLEMENTED] |
| 13.24 | `TestDoTx_Now_StableWithinTransaction` | `Now` returns the same instant on repeated calls inside one transaction, and a different one in the next. The test must use `time.Sleep` inside the transactions to assert correctness. | P2 [IMPLEMENTED] |
| 13.25 | `TestDoTx_MultipleAtomicTimestamps` | A `User` and a `Role` written together both appear on commit, with the same `create_time` and `update_time`. Creating a new role and updating an existing user to have the new role must yield: user's `create_time` unchanged and user's `update_time` equal to the new role's `create_time` and `update_time`. | P2 [IMPLEMENTED] |
| 13.26 | `TestDoTx_MultipleTxTimestamps` | Run many transactions one after the others, each creating multiple values and updating existing one. All values created within a given transaction must have the same `create_time` and `update_time`. All values updated within a given transaction must have the same `update_time`. If transaction A runs before transaction B, then the associated timestamps of A must be less than the timestamps of B | P2 [IMPLEMENTED] |
| 13.27 | `TestDoTx_UnsupportedIsolation_NotImplemented` | On SQLite, `IsolationDefault` and `IsolationSerializable` are accepted (they match what the dialect actually provides) while `IsolationReadCommitted`, `IsolationRepeatableRead` and `IsolationReadOnlyDeferrable` fail with `CodeNotImplemented` before any `BEGIN`, and the handler never runs. §1 requires a capability the dialect cannot provide to fail at call time rather than be accepted and ignored — the driver accepts every level silently, which is exactly the silent degradation this guards. The `[PG]` counterpart is 13.22. | P2 [IMPLEMENTED] |
| 13.28 | `TestDoTx_ReadOnlyDeferrable_SetsDeferrable` **[PG]** | `WithTxIsolation(IsolationReadOnlyDeferrable)` puts the transaction in `SERIALIZABLE READ ONLY DEFERRABLE`, asserted through `SHOW transaction_isolation` and `SHOW transaction_read_only`, and the mode is set before the first statement. `database/sql` can express neither half beyond the isolation level, so the layer emits `SET TRANSACTION` itself; without this the level silently degrades to plain `SERIALIZABLE`. Read-only is implied by the level and need not be requested separately. | P2 [IMPLEMENTED] |
| 13.29 | `TestDoTx_RollbackFailure_IsLogged` | When the rollback of a failed transaction *itself* fails, one Error record is emitted with message `LogMsgRollbackFailed` and the rollback's error text, and the returned error carries **both** `CodeFailedRollback` and the handler's own code, with both underlying errors reachable via `errors.Is`. The failure has to be provoked from the driver (`failRollbackDialector`): closing the pool underneath an open transaction does not break the rollback, so the obvious fixture would pass for the wrong reason. | P2 [IMPLEMENTED] |
| 13.30 | `TestDoTx_RollbackFailure_StillRetriesRetryableCause` | A failed rollback does not by itself end the retry loop: the cause's code still decides, so a retryable handler error is retried and can succeed on the next attempt. A caller classifier refusing `IsFailedRollback` ends it after one attempt — the layer supplies the meaning, the caller keeps the policy (§6.1 of the spec). | P2 [IMPLEMENTED] |
---

## 14. `DB` advisory locks

**File:** `db_test.go` — all **[PG]**; advisory locks have no SQLite equivalent
and must not be faked.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 14.1 | `TestAdvisoryLock_AcquiresAndReleases` | Acquire succeeds; after unlock a second acquisition succeeds. | P5 |
| 14.2 | `TestAdvisoryLock_BlocksSecondHolder` | A second acquisition on another connection blocks until the first unlocks. | P5 |
| 14.3 | `TestAdvisoryLock_ContextCancellation` | A blocked acquisition aborts when its context is cancelled. | P5 |
| 14.4 | `TestAdvisoryLock_UnlockIsIdempotent` | Calling unlock twice does not error or release someone else's lock. | P5 |
| 14.5 | `TestTryAdvisoryLock_SucceedsWhenFree` | Reports acquired with a non-nil unlock. | P5 |
| 14.6 | `TestTryAdvisoryLock_FailsWhenHeld` | Reports not acquired, with a nil unlock and no error — contention is not an error here. | P5 |
| 14.7 | `TestAdvisoryLock_DifferentKeysDoNotContend` | Two different keys are held simultaneously. | P5 |
| 14.8 | `TestAdvisoryLock_UnsupportedDialect_NotImplemented` | On SQLite the call returns `CodeNotImplemented` rather than silently succeeding — a lock that is not a lock is worse than none. | P5 |

---

## 15. `SwapSafeDB`

**File:** `swap_safe_db_test.go`

Concurrency tests use closed channels as broadcast signals: receiving from a
closed channel returns immediately, so `close(ch)` unblocks every current and
future waiter at once, with no risk of a missed send and no buffering to reason
about. Every test in this section runs under `-race`.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 15.1 | `TestNewSwapSafe_Wraps` | Returns a non-nil handle satisfying `ReadWriter`. | P0 |
| 15.2 | `TestSwapSafeDB_DelegatesEveryMethod` | Table-driven over all `Reader` and `Writer` methods: each produces the same result as the same call on the underlying `*DB`. Catches a method added to the interface without a corresponding read-locked shadow — the failure mode this type is most exposed to. | P5 |
| 15.3 | `TestSwapSafeDB_Swap_ReplacesConnection` | After swapping to a second database, reads resolve against the new one. | P5 |
| 15.4 | `TestSwapSafeDB_Swap_NilNewDB_InvalidArgument` | Rejected, and the existing connection remains usable. | P5 |
| 15.5 | `TestSwapSafeDB_Swap_ClosesOldConnection` | The previous handle is closed after the swap. | P5 |
| 15.6 | `TestSwapSafeDB_Swap_WaitsForInFlightOperations` | A long-running read holds the read lock; a concurrent `Swap` does not complete until it finishes. | P5 |
| 15.7 | `TestSwapSafeDB_Swap_ClosesOldOnlyAfterUnlock` | The old connection is closed *after* the exclusive lock is released, so no in-flight statement is cut off mid-execution. | P5 |
| 15.8 | `TestSwapSafeDB_ConcurrentReads_NoRace` | 50 concurrent `LookupByID` calls all succeed with no race. | P5 |
| 15.9 | `TestSwapSafeDB_ConcurrentReadsAndSwap_NoRace` | Readers running while a swap occurs either see the old or the new connection, never a torn handle, and none fails. | P5 |
| 15.10 | `TestSwapSafeDB_Escape_HoldsReadLock` | A concurrent `Swap` waits for the escaped `fn` to return. | P5 |
| 15.11 | `TestSwapSafeDB_DoTx_HoldsReadLockForWholeTransaction` | A `Swap` issued mid-transaction waits for commit — a transaction is pinned to its connection. | P5 |
| 15.12 | `TestSwapSafeDB_DoTx_HandlerReceivesBareDB` | The handler's Reader/Writer are the transaction-scoped handle, not the `SwapSafeDB`, so a nested call cannot deadlock on the mutex. | P5 |
| 15.13 | `TestSwapSafeDB_IsTx_AlwaysFalse` | A `SwapSafeDB` is never itself transaction-scoped. | P5 |
| 15.14 | `TestSwapSafeDB_Close_WaitsForInFlight` | `Close` takes the exclusive lock and does not race a running operation. | P5 |
| 15.15 | `TestSwapSafeDB_ReadsDuringSwapSeeConsistentHandle` | A read that begins before a swap completes entirely against one connection — never half against each. | P5 |

---

## 16. Generic helpers

**File:** `generics_test.go`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 16.1 | `TestLookupBy_ReturnsTypedResult` | Returns `*User` with the expected fields, no type assertion at the call site. | P0 [IMPLEMENTED] |
| 16.2 | `TestLookupBy_NotFound` | Returns `(nil, err)` with `errors.IsNotFound` — a nil pointer, never a zero-valued struct that a caller might mistake for a row. | P0 [IMPLEMENTED] |
| 16.3 | `TestLookupBy_ForwardsOptions` | `WithTableName` reaches the underlying method (verified against a mock Reader capturing the options). | P0 [IMPLEMENTED] |
| 16.4 | `TestLookupWhere_Generic` | Single match, not-found and multiple-records cases mirror §11.2. | P6 |
| 16.5 | `TestFindWhere_ReturnsTypedSlice` | Returns `[]*User` with the expected elements. | P0 [IMPLEMENTED] |
| 16.6 | `TestFindWhere_EmptySlice` | Returns an empty non-nil slice and a nil error. | P0 [IMPLEMENTED] |
| 16.7 | `TestFindWhere_ForwardsOptions` | `WithLimit` and `WithOrder` reach the underlying method. | P6 |
| 16.8 | `TestCreate_Generic` | Inserts, and the row is found afterwards. | P0 [IMPLEMENTED] |
| 16.9 | `TestCreate_Generic_ForwardsOptions` | `WithOnConflict` reaches the underlying `Writer.Create` call (verified against a mock `Writer` capturing the options). | P1 [IMPLEMENTED] |
| 16.10 | `TestUpdate_Generic` | Updates, including forwarding `WithVersion` and surfacing `IsStaleVersion`. | P1 [IMPLEMENTED] |
| 16.11 | `TestUpdate_Generic_ForwardsOptions` | `WithFieldMasks` reaches the underlying `Writer.Update` call (verified against a mock `Writer`). | P1 [IMPLEMENTED] |
| 16.12 | `TestDelete_Generic` | Deletes, and a subsequent lookup is not-found. | P0 [IMPLEMENTED] |
| 16.13 | `TestDelete_Generic_ForwardsOptions` | `WithVersion` reaches the underlying `Writer.Delete` call (verified against a mock `Writer`). | P1 [IMPLEMENTED] |
| 16.14 | `TestDeleteWhere_Generic` | Deletes matching rows of type `T`, leaving others. | P0 [IMPLEMENTED] |
| 16.15 | `TestDeleteWhere_Generic_ForwardsOptions` | `WithReturnRowsAffected` reaches the underlying `Writer.DeleteWhere` call (verified against a mock `Writer`). | P1 [IMPLEMENTED] |
| 16.16 | `TestGenerics_WorkWithMockReadWriter` | Every helper is exercised against a mock, proving they depend only on the interfaces. | P0 [IMPLEMENTED] |
| 16.17 | `TestGenerics_WorkInsideTransaction` | Each helper works with the handler's Reader/Writer inside `DoTx`. | P1 [IMPLEMENTED] |
| 16.18 | `TestGenerics_PropagateWrappedErrors` | The underlying error's code and `Op` chain survive the wrapper unchanged. | P0 [IMPLEMENTED] |

---

## 17. `internal/oplog` — operation recording

**File:** `internal/oplog/operation_test.go`

The audit value types of §7.4.1–7.4.2 of the specification. This package is pure:
it has no database, no context beyond the one `internal/errors` requires, and no
GORM. Every test here is a value-in / value-out assertion and runs at P3.

The property under test throughout is **fidelity**: a recorded argument must
replay as the same value it was bound with, and anything the layer cannot record
faithfully must be refused rather than approximated. A test that asserts only
"no error" would miss precisely the failure mode that matters, so the round-trip
cases assert the returned Go value's *type and value*, not just success.

### 17.1 `MarshalArg` / `UnmarshalArg` round trip

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 17.1.1 | `TestMarshalArg_RoundTripsSupportedTypes` | Table-driven over the whole `driver.Value` space: `nil`, `bool`, `int`, `int8`, `int16`, `int32`, `int64`, `uint`, `uint8`, `uint16`, `uint32`, `uint64`, `float32`, `float64`, `string`, `[]byte`, `time.Time`. Each marshals without error and unmarshals back to the expected Go value. Widening is asserted explicitly, not assumed: every signed kind returns `int64`, every unsigned kind `uint64`, both float kinds `float64` — so a change that silently narrows one is caught. | P3 [IMPLEMENTED] |
| 17.1.2 | `TestMarshalArg_SelectsExpectedOneofCase` | For the same table, the produced `store.QueryArg` carries the expected oneof case (`*store.QueryArg_IntValue`, `_UintValue`, …). Distinct from 17.1.1: a `uint8` mapped to `int_value` would still round-trip through a lenient decoder, and this is what pins the wire encoding. | P3 [IMPLEMENTED] |
| 17.1.3 | `TestMarshalArg_UintAboveMaxInt64` | `uint64(math.MaxUint64)` round-trips exactly. This is the case that justifies `uint_value` existing separately from `int_value`; a collapse to a single signed case fails here and nowhere else. | P3 [IMPLEMENTED] |
| 17.1.4 | `TestMarshalArg_NilYieldsNullValue` | An untyped `nil` produces the `null_value` case (not an unset oneof) and unmarshals back to a nil `any`. | P3 [IMPLEMENTED] |
| 17.1.5 | `TestMarshalArg_BytesNotTreatedAsSlice` | `[]byte` records as `bytes_value`, **not** as a `list_value` of per-byte elements. The `[]byte` case must precede the reflect-based slice branch, and this is the test that holds it there. | P3 [IMPLEMENTED] |
| 17.1.6 | `TestMarshalArg_TimePreservesInstant` | A `time.Time` with nanosecond precision and a non-UTC location round-trips to the same instant (compared with `Time.Equal`, since `timestamppb` normalizes to UTC). Documents that the *instant* is preserved and the *location* is not. | P3 [IMPLEMENTED] |
| 17.1.7 | `TestMarshalArg_SliceRecordsAsList` | `[]string{...}`, `[]int64{...}` and `[3]int{...}` each record as `list_value` with one element per item, in order, and unmarshal to a `[]any` of the widened element values. Asserts the nesting is preserved rather than flattened — the property that keeps the recorded arguments aligned with the placeholders of the recorded clause. | P3 [IMPLEMENTED] |
| 17.1.8 | `TestMarshalArg_NestedAndEmptySlices` | A `[][]int` records as a list of lists; an empty slice records as a `list_value` with no elements and round-trips to an empty (non-nil) `[]any`. | P3 [IMPLEMENTED] |
| 17.1.9 | `TestMarshalArg_MixedSlice` | A `[]any{int64(1), "a", nil}` records element-wise with each element's own case. | P3 [IMPLEMENTED] |
| 17.1.10 | `TestMarshalArg_UnsupportedType_InvalidArgument` | Table-driven over values with no proto representation: a custom struct, a pointer to one, a `map[string]string`, a `chan int`, a `func()`, a `complex128`, and a custom type implementing `driver.Valuer` (which the layer deliberately does **not** call). Each yields `errors.IsInvalidArgument` and a nil result. The `driver.Valuer` case is the one worth stating explicitly: it *looks* bindable, and recording it would require executing caller code at audit time. | P3 [IMPLEMENTED] |
| 17.1.11 | `TestMarshalArg_UnsupportedElement_InvalidArgument` | A slice whose *elements* are unsupported (`[]customType`) fails with `errors.IsInvalidArgument`, and the `Op` chain shows the recursion rather than being flattened to a single frame. | P3 [IMPLEMENTED] |
| 17.1.12 | `TestUnmarshalArg_Nil_InvalidArgument` | A nil `*store.QueryArg` yields `errors.IsInvalidArgument`, not a panic. | P3 [IMPLEMENTED] |
| 17.1.13 | `TestUnmarshalArg_UnsetCase_DataLoss` | A `store.QueryArg` with no oneof case set — the shape a truncated or forward-version payload decodes to — yields `errors.IsDataLoss`. A stored argument that will not decode is an integrity event, not a caller mistake, and this pins that classification. | P3 [IMPLEMENTED] |

### 17.2 `NewWhereClause`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 17.2.1 | `TestNewWhereClause_AllSupportedArgs` | A clause bound with one argument of every supported type succeeds, and `Args` has one entry per argument, in the order given. | P3 [IMPLEMENTED] |
| 17.2.2 | `TestNewWhereClause_PreservesClauseVerbatim` | The clause string is stored byte-for-byte, placeholders included; the layer neither rewrites nor normalizes it. | P3 [IMPLEMENTED] |
| 17.2.3 | `TestNewWhereClause_ArgsRoundTrip` | Feeding each recorded `Args` entry back through `UnmarshalArg` reproduces the original argument list. The end-to-end fidelity assertion 17.1.1 makes per-value. | P3 [IMPLEMENTED] |
| 17.2.4 | `TestNewWhereClause_NoArgs` | A clause with no placeholders yields an empty, non-nil `Args`. | P3 [IMPLEMENTED] |
| 17.2.5 | `TestNewWhereClause_SliceArg_OnePlaceholder` | `"id IN ?"` with a `[]string` records **one** argument holding a list, not N arguments — the recorded shape stays aligned with the single placeholder in the clause. | P3 [IMPLEMENTED] |
| 17.2.6 | `TestNewWhereClause_UnsupportedArg_InvalidArgument` | One unsupported argument among otherwise valid ones fails the whole clause with `errors.IsInvalidArgument` and returns nil. A partially recorded predicate would be worse than none. | P3 [IMPLEMENTED] |

### 17.3 `NewOperation`

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 17.3.1 | `TestNewOperation_SetsAllFields` | For each of `OpCreate`, `OpUpdate`, `OpDelete`: `OpType`, `TypeName`, `FieldMaskPaths` and `SetToNullPaths` are set as passed, and `Value` unmarshals back to a message equal to the input (compared with `proto.Equal`). | P3 [IMPLEMENTED] |
| 17.3.2 | `TestNewOperation_WithOptions_WhereClause` | An operation carrying `Options.Where` retains the clause and its arguments unchanged — the `DeleteWhere` shape, where the predicate is the only description of what was removed. | P3 [IMPLEMENTED] |
| 17.3.3 | `TestNewOperation_WithOptions_OnConflict` | An operation carrying `Options.OnConflict` with `CONFLICT_ACTION_DO_UPDATE` retains `Columns`, `Action` and `UpdateColumns`. | P3 [IMPLEMENTED] |
| 17.3.4 | `TestNewOperation_NilOptions` | `opts == nil` yields an operation with `Options` nil — "no recorded option" is representable and is not an error. | P3 [IMPLEMENTED] |
| 17.3.5 | `TestNewOperation_NilValue` | `value == nil` succeeds with an empty `Value`, which is the `DeleteWhere` case: a predicate delete has no single value. | P3 [IMPLEMENTED] |
| 17.3.6 | `TestNewOperation_ValueWithoutProtoRepresentation_InvalidArgument` | A value with no proto representation — a locally declared `type invalidType struct{ name string }`, a pointer to one, a `map[string]string`, a plain `string` — yields `errors.IsInvalidArgument` and a nil result. `value` is typed `any` (matching `Writer`, which takes `any`), so the check is a runtime one and this is the test that holds it. Asserts the failure is surfaced rather than silently recorded as an empty payload, which would produce an operation that looks complete and replays as a no-op. | P3 [IMPLEMENTED] |
| 17.3.7 | `TestNewOperation_EmptyFieldMasksAndNullPaths` | Empty and nil mask slices are recorded as-is and do not become non-nil empty slices that a later hash would treat as distinct. | P3 [IMPLEMENTED] |
| 17.3.8 | `TestNewOperation_TypedNilMessage` | A typed nil (`(*store.Metadata)(nil)` passed as `any`) is a non-nil interface and so reaches the marshal path; it records an empty payload without error. Pins the behaviour of the case that `value == nil` does *not* catch. | P3 [IMPLEMENTED] |

### 17.4 `MarshalOperations` / `UnmarshalOperations`

The payload plaintext boundary of §7.4.3. The operations of a transaction are an
ordered FIFO sequence, so the property under test is that **order and content
both survive** the encode/decode round trip — a boundary that preserved content
but reordered would produce an audit record that replays the transaction wrong
while looking intact.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 17.4.1 | `TestMarshalOperations_RoundTrip` | A sequence of three operations — one `CREATE`, one `UPDATE`, one `DELETE`, with distinct type names, field masks and null paths — encodes and decodes back to an equal sequence, compared field by field with `proto.Equal`. | P3 [IMPLEMENTED] |
| 17.4.2 | `TestMarshalOperations_PreservesOrder` | The decoded sequence is in the same order as the input, asserted on a sequence long enough that a reversal or a sort could not coincide with it. Order carries the execution order, so this is the boundary's load-bearing property. | P3 [IMPLEMENTED] |
| 17.4.3 | `TestMarshalOperations_PreservesOptions` | An operation carrying `Options.Where` (clause plus bound arguments) and one carrying `Options.OnConflict` both survive the round trip, arguments included — the nested messages are the part a shallow copy would lose. | P3 [IMPLEMENTED] |
| 17.4.4 | `TestMarshalOperations_SingleOperation` | The one-operation case, which is what `WithOplog` produces. | P3 [IMPLEMENTED] |
| 17.4.5 | `TestMarshalOperations_EmptyAndNil` | A nil slice and an empty slice both encode without error, and decode back to an empty, non-nil slice. An entry with no operations is representable, not an error. | P3 [IMPLEMENTED] |
| 17.4.6 | `TestMarshalOperations_NilElement_InvalidArgument` | A nil `*Operation` in the slice, and an `&Operation{}` whose embedded message is nil, each yield `errors.IsInvalidArgument` and a nil payload — not a panic, and not a silently skipped element. | P3 [IMPLEMENTED] |
| 17.4.7 | `TestUnmarshalOperations_Garbage_DataLoss` | Bytes that are not a valid `Operations` message yield `errors.IsDataLoss`. A stored payload that will not parse is an integrity event, not a caller mistake. | P3 [IMPLEMENTED] |
| 17.4.8 | `TestUnmarshalOperations_EmptyPayload` | Both a nil and a zero-length payload decode to an empty, non-nil slice without error — the inverse of 17.4.5, and the shape a legitimately empty entry produces. | P3 [IMPLEMENTED] |
| 17.4.9 | `TestMarshalOperations_DecodedValueRoundTrips` | The `Value` bytes of a decoded operation still unmarshal to the original model message. Guards the nesting: the operation's own payload is opaque bytes to this boundary and must pass through untouched. | P3 [IMPLEMENTED] |

### 17.5 Entry timestamp round trip **[PG]**

The one database-dependent case in this section, and it is here deliberately: it
guards a decision taken in phase 3a (§7.4 — hashed timestamps are stored as
`bigint` Unix nanoseconds, not `timestamptz`) that only a real driver can
falsify. It runs once entry persistence exists, in phase 3b.

It must be **[PG]**. SQLite round-trips full nanoseconds, so a regression that
reintroduces a timestamp column for a hashed value passes on SQLite and fails
only in production — which is precisely the failure this test exists to catch.

| # | Test | What it asserts | Phase |
|---|---|---|:--:|
| 17.5.1 | `TestEntry_TimestampRoundTrip_ExactNanos` **[PG]** | An entry built with a `create_time` carrying non-zero nanoseconds below the microsecond (e.g. `…123456789`) is written and read back with `CreateTimeNs` **bit-identical**, and `UpdateTimeNs` equal to it. Fails the moment either column becomes a `timestamptz`, which would truncate to microseconds. | P3b |
| 17.5.2 | `TestEntry_TimestampRoundTrip_HashAndAADSurvive` **[PG]** | After that round trip, the stored entry's recomputed hash matches its stored `hash`, and `Decrypt` succeeds. This is the consequence that matters: a truncated timestamp breaks the chain *and* the AAD, so the entry would be both unverifiable and undecryptable. | P3b |

---

## 18. Coverage matrix

Every declared element of phase 0 maps to at least one test.

| Element | Sections |
|---|---|
| `Reader` (7 methods) | 1, 11 |
| `Writer` (8 methods) | 1, 12, 12.5, 13, 14 |
| `ReadWriter`, `TxHandler`, `Rows` | 1, 13, 11.4 |
| `DB`, `Open`, `New`, `newDB`, `Ping`, `Close`, `Escape` | 10 |
| `SwapSafeDB`, `NewSwapSafe`, `Swap` | 15 |
| `Option`, `options`, `getOpts`, `getOptsFrom` | 3 |
| 34 option constructors | 4 |
| `IsolationLevel`, `LockMode`, `OnConflict`, `ConflictAction` | 4.3.5, 4.3.6, 4.5.4 |
| Hook and callback types | 4.4, 12.4 |
| `wrapErrorIfNotNil`, `classifyDriverError` | 5 |
| `defaultRetryable`, `isRetryable` | 6 |
| `Backoff`, `ConstBackoff`, `ExpBackoff` | 7 |
| `CircuitBreaker`, `CircuitState` | 8 |
| `gormLogger`, `newGORMLogger` | 9 |
| Generic helpers (7) | 16 |
| New `internal/errors` codes and predicates | 2 |
| `oplog.Operation`, `NewOperation` | 17.3 |
| `oplog.NewWhereClause` | 17.2 |
| `oplog.MarshalArg`, `UnmarshalArg` | 17.1 |
| `oplog.MarshalOperations`, `UnmarshalOperations` | 17.4 |
| `create_time_ns` / `update_time_ns` storage exactness | 17.5 [PG] |

### Phase 0 acceptance suite

Sections 1, 2, 3, 4.1–4.8, 5, 6, 7.1–7.2, 8.1–8.2, 9, 10.1–10.16, 10.18–10.22, 11.1, 11.3
(excluding limit/order/lock), 12.1 (excluding hooks and conflict), 12.3
(excluding version and vet-for-write), 12.5 (excluding query timeout), 16
(excluding version, forwarding and transaction cases).

Two suite-wide conditions:

- The whole package runs clean under `-race`.
- No test reaches into `*gorm.DB` except through the documented helpers or
  `Escape`. A test that needs raw access to assert an outcome uses the raw-GORM
  helpers; a test that needs it to *perform* the operation under test is
  testing the wrong thing.

---

## Limitations and future considerations

Known gaps in this test list, recorded so they are a tracked decision rather than
a silent omission. None of these block phase 0; they are candidates for a later
pass once the corresponding phase's implementation exists to test against.

**Read routing options (`WithPrimary`, `WithLSNWait`) are exercised only at the
option-resolution level (§4.6), not behaviourally.** Every `Reader` method
documents both as supported, but no test in §11 verifies that a read is actually
routed to the primary or that the LSN wait actually blocks and falls back. This
needs the replica-routing infrastructure of phase 5 and, for a real assertion
that a *specific* connection served a *specific* read, either a `[PG]`
integration setup with two distinguishable databases or a fake resolver seam —
neither exists yet. Add behavioural tests once phase 5 lands, mirroring 10.17.

**`WithLockForUpdate` is documented on `LookupByID` and `LookupWhere` (in
addition to `FindWhere`) but only `FindWhere` has a test (11.3.10).** The clause
itself is identical across the three methods, so the risk of an
untested divergence is low, but the coverage gap is real. Add symmetric `[PG]`
tests for the other two when phase 6 lands.

**No write-path `WithQueryTimeout` test.** §11.1.8 covers the option on a read;
no equivalent exists for `Create`, `Update`, `Delete`, `DeleteWhere` or `Exec`,
though all of them document it as supported. The mechanism is presumably shared
with the read path (a single per-call deadline applied to the statement), so a
read-path test gives some confidence, but a write-path instance should be added
in phase 5 alongside the other `WithQueryTimeout` tests to close the gap
explicitly rather than by inference.

**`SwapSafeDB` has no test that a held `AdvisoryLock` blocks a concurrent
`Swap`.** `swap_safe_db.go` documents that `AdvisoryLock`'s read lock is "held
until the returned unlock function is called," which implies a long-held
advisory lock delays a swap exactly as a long transaction does (15.11). No test
in §14 or §15 exercises this interaction. Add one alongside the advisory-lock
suite once phase 5 lands, following the same closed-channel handshake pattern as
the rest of §15.

**Unsupported-option no-op coverage is demonstrative, not exhaustive.** §4.9
shows the no-op rule with a small number of concrete, meaningful cases
(`WithVersionColumn` without `WithVersion`; a hook option passed to
`DeleteWhere`) rather than enumerating every option/method pair that does not
apply — the combinatorial size of that sweep is large and most pairs would be
exercising the same code path (an option simply never read by that method's
implementation). If a future regression suggests the no-op rule is not applied
uniformly, this is the place to add a targeted table-driven test rather than
attempting the full combinatorial sweep up front.

---

## TODOs