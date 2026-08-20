package errors

import "google.golang.org/grpc/codes"

// Code is a typed enumeration of core error codes.
// Mirrors gRPC status codes but is decoupled from the transport.
type Code int

const (
	CodeUnknown            Code = iota // 0 — unknown error (use specific codes below)
	CodeInternal           Code = iota // 1 — unexpected internal error
	CodeInvalidArgument                // 2 — caller provided invalid input
	CodeNotFound                       // 3 — generic not-found (use specific variants below)
	CodeKeyNotFound                    // 4
	CodePolicyNotFound                 // 5
	CodeTemplateNotFound               // 6
	CodeProviderNotFound               // 7
	CodePolicyViolation                // 8 — operation denied by policy
	CodeAlreadyExists                  // 9 — resource already exists
	CodeNotImplemented                 // 10 — stub / future feature
	CodeUnauthenticated                // 11 — missing / invalid credentials
	CodeUnavailable                    // 12 — provider temporarily unavailable
	CodeDataLoss                       // 13 — data corruption detected
	CodeFailedPrecondition             // 14 — lifecycle / state precondition not met
	CodeWrapping                       // 15 — error during object wrapping (encryption)
	CodeUnwrapping                     // 16 — error during object unwrapping (decryption)

	// Storage-layer codes (17+). These name conditions the persistence layer must
	// surface distinctly so callers can branch on meaning rather than on driver
	// strings. Conditions already covered by a generic code above deliberately
	// reuse it instead of gaining a storage-specific duplicate:
	//
	//	zero rows for a key or predicate  → CodeNotFound
	//	unique-constraint violation       → CodeAlreadyExists
	//	bad model / contradictory options → CodeInvalidArgument
	//	connection loss / retries spent   → CodeUnavailable
	//	corruption / integrity failure    → CodeDataLoss
	//	unsupported by the active dialect → CodeNotImplemented

	CodeMultipleRecords       // 17 — a single-row lookup matched more than one row
	CodeStaleVersion          // 18 — optimistic-lock compare-and-swap matched zero rows
	CodeForeignKeyViolated    // 19 — foreign-key constraint violation
	CodeSerializationFailure  // 20 — transaction serialization failure (retryable)
	CodeDeadlock              // 21 — deadlock detected (retryable)
	CodeTicketNotFound        // 22 — oplog domain ticket row absent (not seeded)
	CodeTicketAlreadyRedeemed // 23 — another transaction advanced the domain sequence first
	CodeFailedRollback        // 24 — a transaction rollback itself failed
)

// GRPCCode maps an core Code to the nearest gRPC status code.
// For non-core errors (e.g. wrapped stdlib errors), returns codes.Internal.
func GRPCCode(err error) codes.Code {
	if err == nil {
		return codes.OK
	}
	var e *Error
	if !stderrsAs(err, &e) {
		return codes.Internal
	}
	switch e.Code {
	case CodeKeyNotFound, CodePolicyNotFound, CodeTemplateNotFound,
		CodeProviderNotFound, CodeNotFound, CodeTicketNotFound:
		return codes.NotFound
	case CodePolicyViolation:
		return codes.PermissionDenied
	case CodeInvalidArgument:
		return codes.InvalidArgument
	case CodeStaleVersion, CodeSerializationFailure, CodeDeadlock, CodeTicketAlreadyRedeemed:
		// gRPC Aborted is defined for concurrency conflicts: transaction aborts
		// and sequencer/compare-and-swap check failures.
		return codes.Aborted
	case CodeForeignKeyViolated:
		return codes.FailedPrecondition
	case CodeAlreadyExists:
		return codes.AlreadyExists
	case CodeNotImplemented:
		return codes.Unimplemented
	case CodeUnauthenticated:
		return codes.Unauthenticated
	case CodeUnavailable:
		return codes.Unavailable
	case CodeDataLoss:
		return codes.DataLoss
	case CodeFailedPrecondition:
		return codes.FailedPrecondition
	default:
		return codes.Internal
	}
}

// IsKeyNotFound reports whether err was caused by a missing key.
func IsKeyNotFound(err error) bool { return hasCode(err, CodeKeyNotFound) }

// IsPolicyNotFound reports whether err was caused by a missing policy.
func IsPolicyNotFound(err error) bool { return hasCode(err, CodePolicyNotFound) }

// IsProviderNotFound reports whether err was caused by a missing provider.
func IsProviderNotFound(err error) bool { return hasCode(err, CodeProviderNotFound) }

// IsPolicyViolation reports whether err was caused by a policy denial.
func IsPolicyViolation(err error) bool { return hasCode(err, CodePolicyViolation) }

// IsNotFound reports whether err is any "not found" variant.
func IsNotFound(err error) bool {
	return hasCode(err, CodeNotFound, CodeKeyNotFound, CodePolicyNotFound,
		CodeTemplateNotFound, CodeProviderNotFound, CodeTicketNotFound)
}

// IsNotImplemented reports whether the operation is a stub.
func IsNotImplemented(err error) bool { return hasCode(err, CodeNotImplemented) }

// IsAlreadyExists reports whether the resource already exists.
func IsAlreadyExists(err error) bool { return hasCode(err, CodeAlreadyExists) }

// IsInvalidArgument reports whether err was caused by invalid input.
func IsInvalidArgument(err error) bool { return hasCode(err, CodeInvalidArgument) }

// IsFailedPrecondition reports whether err was caused by a lifecycle/state precondition not being met.
func IsFailedPrecondition(err error) bool { return hasCode(err, CodeFailedPrecondition) }

// IsUnavailable reports whether err was caused by a temporary unavailability of a provider.
func IsUnavailable(err error) bool { return hasCode(err, CodeUnavailable) }

// IsMultipleRecords reports whether a single-row lookup matched more than one row.
// The predicate is not unique, or the data violates a uniqueness assumption.
func IsMultipleRecords(err error) bool { return hasCode(err, CodeMultipleRecords) }

// IsStaleVersion reports whether an optimistic-lock compare-and-swap lost its race.
// The caller should re-read the row and retry, never treat it as "record gone".
func IsStaleVersion(err error) bool { return hasCode(err, CodeStaleVersion) }

// IsForeignKeyViolated reports whether err was caused by a foreign-key violation.
func IsForeignKeyViolated(err error) bool { return hasCode(err, CodeForeignKeyViolated) }

// IsSerializationFailure reports whether a transaction aborted with a serialization failure.
func IsSerializationFailure(err error) bool { return hasCode(err, CodeSerializationFailure) }

// IsDeadlock reports whether the database detected a deadlock.
func IsDeadlock(err error) bool { return hasCode(err, CodeDeadlock) }

// IsTicketNotFound reports whether an oplog domain ticket row is absent.
// This is an operational error: the domain was never seeded by a migration.
func IsTicketNotFound(err error) bool { return hasCode(err, CodeTicketNotFound) }

// IsTicketAlreadyRedeemed reports whether another transaction advanced the
// oplog domain sequence first. The whole unit of work should be retried.
func IsTicketAlreadyRedeemed(err error) bool { return hasCode(err, CodeTicketAlreadyRedeemed) }

// IsFailedRollback reports whether a transaction rollback itself failed.
//
// It never travels alone: the error that caused the rollback is reported
// alongside it and keeps its own code, so this predicate answers "the undo may
// not have happened" while the usual predicates still answer "here is what went
// wrong". Whether that combination is worth another attempt is the caller's
// decision, expressible with WithRetryable.
func IsFailedRollback(err error) bool { return hasCode(err, CodeFailedRollback) }

// IsConcurrencyConflict reports whether err is any conflict that a bounded retry
// can legitimately resolve: a lost compare-and-swap, a serialization failure, a
// deadlock, or a redeemed ticket.
//
// It describes the *meaning* of the error only. Whether to retry, how often, and
// with what backoff is the caller's policy, not this package's.
func IsConcurrencyConflict(err error) bool {
	return hasCode(err, CodeStaleVersion, CodeSerializationFailure,
		CodeDeadlock, CodeTicketAlreadyRedeemed)
}

// hasCode returns true if any error in the chain is an *Error with one of the given codes.
func hasCode(err error, codes ...Code) bool {
	var e *Error
	if !stderrsAs(err, &e) {
		return false
	}
	for _, c := range codes {
		if e.Code == c {
			return true
		}
	}
	if e.Wrapped != nil {
		return hasCode(e.Wrapped, codes...)
	}
	return false
}
