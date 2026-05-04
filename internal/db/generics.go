package db

import "context"

// LookupBy fetches a single record by primary key and returns it as a typed pointer.
// Returns (nil, CodeNotFound) if no row matches.
//
// Applicable options:
//   - [WithTableName]   — override the GORM-derived table name.
//   - [WithWhereClause] — append an extra WHERE predicate to the lookup.
//
// Example:
//
//	key, err := db.LookupBy[storedKey](ctx, r, "key_01HX...")
func LookupBy[T any](ctx context.Context, r Reader, id string, opt ...Option) (*T, error) {
	panic("not implemented")
}

// SearchWhere fetches all records matching where/args and returns them as a typed slice.
// Returns an empty slice (not CodeNotFound) when no rows match.
//
// Applicable options:
//   - [WithTableName]   — override the GORM-derived table name.
//   - [WithWhereClause] — append an additional WHERE predicate beyond the primary one.
//
// Example:
//
//	keys, err := db.SearchWhere[storedKey](ctx, r, "policy_id = ?", []any{policyID})
func SearchWhere[T any](ctx context.Context, r Reader, where string, args []any, opt ...Option) ([]*T, error) {
	panic("not implemented")
}

// Create inserts value, running the before/after write hooks and VetForWrite first.
//
// Applicable options:
//   - [WithBeforeWrite]     — hook called before the INSERT; a non-nil return aborts the operation.
//   - [WithAfterWrite]      — hook called after a successful INSERT.
//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
//   - [WithOplogMessage]    — write a signed [OplogEntry] in the same transaction.
//   - [WithTableName]       — override the GORM-derived table name.
//
// Example:
//
//	if err := db.Create(ctx, w, &myModel); err != nil { ... }
func Create[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	panic("not implemented")
}

// Update saves value with before/after write hooks applied.
// Pass [WithWhereClause] to add extra predicates such as a version check.
//
// Applicable options:
//   - [WithBeforeWrite]     — hook called before the UPDATE; a non-nil return aborts the operation.
//   - [WithAfterWrite]      — hook called after a successful UPDATE.
//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
//   - [WithColumns]         — restrict the UPDATE to specific columns only.
//   - [WithWhereClause]     — add extra predicates (e.g. an optimistic-lock version check).
//   - [WithOplogMessage]    — write a signed [OplogEntry] in the same transaction.
//   - [WithTableName]       — override the GORM-derived table name.
//
// Example:
//
//	if err := db.Update(ctx, w, &myModel, db.WithWhereClause("version = ?", ver)); err != nil { ... }
func Update[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	panic("not implemented")
}

// Delete removes value by its primary key.
//
// Applicable options:
//   - [WithBeforeWrite]     — hook called before the DELETE; a non-nil return aborts the operation.
//   - [WithAfterWrite]      — hook called after a successful DELETE.
//   - [WithSkipVetForWrite] — skip the [core.VetForWriter] check.
//   - [WithOplogMessage]    — write a signed [OplogEntry] in the same transaction.
//   - [WithTableName]       — override the GORM-derived table name.
//
// Example:
//
//	if err := db.Delete(ctx, w, &myModel); err != nil { ... }
func Delete[T any](ctx context.Context, w Writer, value *T, opt ...Option) error {
	panic("not implemented")
}

// DeleteWhere removes all records of model type T matching where/args.
// Does not invoke BeforeWrite/AfterWrite hooks or VetForWrite.
//
// Applicable options:
//   - [WithTableName] — override the GORM-derived table name.
//
// Example:
//
//	if err := db.DeleteWhere[storedKeyVersion](ctx, w, "key_id = ?", []any{keyID}); err != nil { ... }
func DeleteWhere[T any](ctx context.Context, w Writer, where string, args []any, opt ...Option) error {
	panic("not implemented")
}
