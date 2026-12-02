// Package db is the thin storage layer of citius-server.
//
// It owns the connection, the transaction boundary and the meaning of errors,
// and hands repositories the *gorm.DB for everything else. The implementation
// contract is internal/db/design-docs/persistent-storage-spec-v3.md.
//
// # Scope
//
//  1. It opens and configures the database, runs units of work with retries,
//     and translates driver errors into stable codes. Nothing else.
//  2. Repositories use GORM directly through [Handle.Execute]: queries, CRUD,
//     version guards, ON CONFLICT and locking clauses are GORM calls written in
//     the repository.
//  3. Mechanism, not policy: the caller decides when to retry, which isolation
//     level an operation needs, and which invariant a write must check.
//  4. No application logic: no audit log, outbox relay, cache or scheduler.
//
// # Quick start
//
//	// The binary chooses the dialect by importing its package:
//	h, err := postgres.Open(ctx, dsn, // internal/db/postgres; or sqlite.Open
//	    db.WithMaxOpenConns(25),
//	    db.WithConnMaxLifetime(30*time.Minute),
//	)
//	if err != nil { ... }
//	defer h.Close()
//
//	// A repository depends on db.Handle and uses GORM inside Execute:
//	err = h.Execute(ctx, func(tx *gorm.DB) error {
//	    return tx.Create(&row).Error
//	})
//
//	// A unit of work, retried on serialization failures and lost version races:
//	err = h.DoTx(ctx, func(ctx context.Context, tx db.Handle) error {
//	    return tx.Execute(ctx, func(g *gorm.DB) error {
//	        res := g.Model(&keyRow{}).
//	            Where("key_id = ? AND row_version = ?", id, observed).
//	            Updates(map[string]any{"row_version": observed + 1})
//	        return db.CheckRows(ctx, res, true)
//	    })
//	}, db.WithBackoff(db.ExpBackoff{}))
//
// # Import policy
//
// db may import internal/errors, the stdlib and gorm.io/gorm. It imports no
// database driver: dialects plug in through [Driver], implemented by
// internal/db/postgres and internal/db/sqlite, so a binary links a driver only
// by importing its dialect package. It must NOT import any domain package (key,
// policy, provider, service, app, template, storage).
package db
