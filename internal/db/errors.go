package db

import (
	"context"

	"gorm.io/gorm"

	"github.com/agile-crypto/citius-server/internal/errors"
)

// wrapError converts a GORM or driver-level error into a domain [errors.Error].
// It is called by every [Reader] and [Writer] method before returning an error.
// op must be the calling operation string (e.g. "db.(*DB).Create").
//
// Mapping:
//
//	gorm.ErrRecordNotFound          → CodeNotFound
//	gorm.ErrDuplicatedKey           → CodeAlreadyExists
//	gorm.ErrForeignKeyViolated      → CodeFailedPrecondition
//	gorm.ErrInvalidData             → CodeInvalidArgument
//	gorm.ErrPrimaryKeyRequired      → CodeInvalidArgument
//	gorm.ErrModelValueRequired      → CodeInvalidArgument
//	Postgres 40001/40P01, SQLite BUSY/LOCKED → CodeUnavailable (also retryable)
//	Postgres 57P01 / connection refused      → CodeUnavailable
//	Disk full / data corruption indicators   → CodeDataLoss
//	Already a *errors.Error                  → preserve code, wrap under op
//	Any other                                → CodeInternal
func wrapError(ctx context.Context, op errors.Op, err error) error { panic("not implemented") }

// isRetryable reports whether err is a transient conflict that [Writer.DoTx] should retry.
// Detects: Postgres SQLSTATE 40001 (serialization failure), 40P01 (deadlock),
// SQLite SQLITE_BUSY (error code 5), SQLITE_LOCKED (error code 6).
func isRetryable(err error) bool { panic("not implemented") }

// classifyDriverError maps driver-level errors that are not surfaced as GORM sentinel
// errors to the appropriate domain [errors.Code] via string or numeric code inspection.
func classifyDriverError(err error) errors.Code { panic("not implemented") }

// Ensure the GORM package is used (sentinel errors referenced in wrapError).
var _ = gorm.ErrRecordNotFound
