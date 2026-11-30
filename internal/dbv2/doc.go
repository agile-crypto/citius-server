// Package dbv2 is the thin storage layer of citius-server.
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
//	db, err := dbv2.Open(ctx, dbv2.DBNamePostgres, dsn,
//	    dbv2.WithMaxOpenConns(25),
//	    dbv2.WithConnMaxLifetime(30*time.Minute),
//	)
//	if err != nil { ... }
//	defer db.Close()
//
//	// A repository depends on dbv2.Handle and uses GORM inside Execute:
//	err = h.Execute(ctx, func(tx *gorm.DB) error {
//	    return tx.Create(&row).Error
//	})
//
//	// A unit of work, retried on serialization failures and lost version races:
//	err = db.DoTx(ctx, func(ctx context.Context, tx dbv2.Handle) error {
//	    now, _ := tx.Now(ctx)
//	    return tx.Execute(ctx, func(g *gorm.DB) error {
//	        res := g.Model(&keyRow{}).
//	            Where("key_id = ? AND row_version = ?", id, observed).
//	            Updates(map[string]any{"row_version": observed + 1, "update_time": now})
//	        return dbv2.CheckRows(ctx, res, true)
//	    })
//	}, dbv2.WithBackoff(dbv2.ExpBackoff{}))
//
// # Import policy
//
// dbv2 may import internal/errors, the stdlib, gorm.io/* and the two GORM
// drivers. mattn/go-sqlite3 is named in errors.go only, to read SQLite result
// codes. It must NOT import any domain package (key, policy, provider, service,
// app, template, storage).
package dbv2
