// Package db is the database abstraction layer for citius-server.
//
// It wraps GORM and exposes [Reader], [Writer], and [ReadWriter] interfaces
// that repositories depend on instead of *gorm.DB directly.
//
// # Types
//
//   - [DB] — plain GORM wrapper; no mutex; use directly in tests or
//     single-server deployments.
//   - [SwapSafeDB] — embeds *DB and adds a mutex; use in production services
//     that need zero-downtime connection replacement ([SwapSafeDB.Swap]).
//
// # Quick start
//
//	raw, err := db.New(ctx, postgres.Open(dsn), db.WithOplogKey(hmacKey))
//	if err != nil { ... }
//	prod := db.NewSwapSafe(raw)
//	defer prod.Close()
//
//	// In a repository (depends on Reader/Writer, not *DB):
//	key, err := db.LookupBy[storedKey](ctx, r, id)
//
//	// Transaction:
//	err = prod.DoTx(ctx, func(ctx context.Context, r db.Reader, w db.Writer) error {
//	    return db.Create(ctx, w, &myModel)
//	})
//
// # Import policy
//
//	internal/db imports: internal/core, internal/errors, stdlib, gorm.io/*,
//	                     github.com/go-gormigrate/gormigrate/v2
//	internal/db MUST NOT import: internal/key, internal/policy, internal/provider,
//	                             internal/service, internal/app, internal/template,
//	                             internal/storage
//
// # Required dependencies (add via go get before building)
//
//	gorm.io/gorm
//	gorm.io/plugin/dbresolver
//	github.com/go-gormigrate/gormigrate/v2
package db
