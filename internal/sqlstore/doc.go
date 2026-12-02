// Package sqlstore is the SQL storage adapter: it implements the domain
// repository interfaces (key.Repository, and policy and provider to come) on the
// storage layer (internal/db), through GORM.
//
// The domain packages define the repository interfaces and stay storage-free;
// this package is the only one importing both a domain package and
// internal/db. A binary that stores in SQL wires this package with a dialect
// (internal/db/postgres or internal/db/sqlite); a binary that does not, such as
// the Vault plugin, never imports it and links neither GORM nor a database
// driver.
//
// Every aggregate's repository lives here rather than in one package per
// aggregate: they share row conversions, the version-guard pattern and
// transactions spanning several aggregates (spec v3 §1).
package sqlstore
