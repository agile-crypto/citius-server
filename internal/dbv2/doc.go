// Package dbv2 is the persistent storage abstraction for citius-server.
//
// It wraps GORM and exposes [Reader], [Writer] and [ReadWriter] interfaces that
// repositories depend on instead of *gorm.DB, making the persistence layer the
// single choke point through which all storage access flows.
//
// The implementation contract is
// internal/db/design-docs/gorm-persistent-storage-spec.md. This package
// supersedes internal/db, which is preserved untouched until callers migrate.
//
// # Scope contract
//
//  1. It abstracts the link between Go data and SQL storage. Nothing outside it
//     touches GORM or the driver.
//  2. It provides mechanism, not policy. Every option is a primitive the
//     application composes; the layer never decides when to retry, which
//     invariant to enforce, or how to reconcile.
//  3. It contains no application logic and no failure-recovery machinery — no
//     reconcilers, state machines, outbox relays or business rules.
//
// # Types
//
//   - [DB] — plain GORM wrapper implementing [ReadWriter]. No mutex. Use in
//     tests and single-node services.
//   - [SwapSafeDB] — embeds *[DB] and adds a mutex so [SwapSafeDB.Swap] can
//     replace the underlying connection with no data race. Use in long-lived
//     services that need credential rotation or replica promotion.
//
// Both satisfy [ReadWriter], so the choice is a deployment concern invisible to
// repositories.
//
// # Quick start
//
//	handle, err := dbv2.New(ctx, postgres.Open(dsn),
//	    dbv2.WithMaxOpenConns(25),
//	    dbv2.WithConnMaxLifetime(30*time.Minute),
//	)
//	if err != nil { ... }
//	defer handle.Close()
//
//	// A repository depends on Reader/Writer, never on *DB:
//	user, err := dbv2.LookupBy[User](ctx, handle, id)
//
//	// A unit of work:
//	err = handle.DoTx(ctx, func(ctx context.Context, r dbv2.Reader, w dbv2.Writer) error {
//	    return dbv2.Create(ctx, w, &model)
//	})
//
// # Implementation status
//
// This package is being built in the phases defined by §11 of the
// specification. Phase 0 (Foundation) declares the complete interface, type and
// option surface so it never churns, and implements only what carries no
// behaviour: option constructors, option resolution, and trivial constructors.
// Every other body is a stub returning [errors.CodeNotImplemented], so a
// premature call fails loudly instead of silently succeeding.
//
// Landing per phase:
//
//	phase 0  Reader/Writer/ReadWriter, DB, New, pool config, Escape, generics,
//	         slog logger, error translation, default retry classifier
//	phase 1  WithVersion, WithOnConflict, WithFieldMasks/WithNullPaths,
//	         WithReturnRowsAffected, DoTx retry loop
//	phase 2  IsTx, join-vs-WithNestedTransaction, WithTxIsolation, WithReadOnly, Now,
//	         write hooks
//	phase 3  oplog: Ticketer, Oplog, audit options
//	phase 4  Migrator, advisory-lock single runner, seeding
//	phase 5  SwapSafeDB, CircuitBreaker wiring, WithQueryTimeout, advisory
//	         locks, replica routing
//	phase 6  LookupWhere, Query, Exec, ScanRows, WithLimit/WithOrder,
//	         WithLockForUpdate
//
// # Import policy
//
// dbv2 may import internal/core, internal/errors, the generated
// gen/go/server/store protos, the stdlib, gorm.io/*, gormigrate, and the
// KMS-wrapping library. It must NOT import any domain package (key, policy,
// provider, service, app, template, storage).
//
// Drivers (gorm.io/driver/postgres, gorm.io/driver/sqlite) are selected at the
// binary layer and reach this package only as a gorm.Dialector.
package dbv2
