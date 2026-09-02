package oplog

import (
	"context"

	"github.com/agile-crypto/citius-server/internal/wrapping"
)

// DivergenceKind names how a chain failed to verify. The four cases are the
// tamper signatures the chain can actually tell apart, and each points at a
// different response, so they are reported separately rather than collapsed into
// a single "invalid".
type DivergenceKind int

const (
	// DivergenceNone means the range verified cleanly.
	DivergenceNone DivergenceKind = iota

	// DivergenceHashMismatch means an entry's recomputed hash does not match the
	// hash stored on it: the entry was edited.
	DivergenceHashMismatch

	// DivergenceBrokenLink means an entry's prev_hash does not match its
	// predecessor's recomputed hash: an entry was replaced.
	DivergenceBrokenLink

	// DivergenceVersionGap means the versions are not contiguous: an entry was
	// deleted.
	DivergenceVersionGap

	// DivergenceHeadMismatch means the recomputed tail does not match the
	// domain's ticket head: the chain was truncated.
	DivergenceHeadMismatch
)

// ChainResult reports what a chain verification actually covered and what it
// found. It is returned on success and on divergence alike — an operator's next
// question after "invalid" is always "where, and how", and re-running
// verification over a large range to answer it is wasted work.
type ChainResult struct {
	// Domain the range belongs to.
	Domain string

	// From, To are the version bounds actually verified, which may be narrower
	// than requested when the range ends early.
	From, To uint32

	// Verified is the number of entries checked.
	Verified int

	// Head is the recomputed hash of the last entry in the range.
	Head *wrapping.HashBlob

	// HeadMatched reports whether Head equalled the domain's ticket head. False
	// when the range does not end at the domain head — check EndsAtHead before
	// reading anything into it.
	HeadMatched bool

	// EndsAtHead reports whether To was the domain's current version, i.e.
	// whether a tail-truncation check was possible at all.
	EndsAtHead bool

	// DivergedAt is the version of the first entry that failed, and Divergence
	// says how. Zero and DivergenceNone when the range verified cleanly.
	DivergedAt uint32
	Divergence DivergenceKind
}

// VerifyChain checks that a range of entries forms an unbroken chain, and that
// its tail matches head when the range ends at the domain head.
//
// For each entry it recomputes the hash through h and compares it with the hash
// stored on the entry, checks that the entry's prev_hash equals its
// predecessor's recomputed hash, and checks that versions are contiguous. The
// first entry's prev_hash is checked against its predecessor only when the range
// starts mid-chain; a range starting at version 1 is checked against
// [Genesis].
//
// Verification uses the [wrapping.Hasher]'s Verify, never Hash-and-compare:
// each entry records the algorithm that produced its hash, and re-hashing a
// historical entry with today's algorithm would fail on every entry written
// before a hash migration.
//
// It needs no decryption key. The chain covers the ciphertext (§7.5), so a party
// holding only read access can prove the history is intact without being able to
// read it.
//
// **Verification stops at the first divergence.** That is what an alert needs,
// and it keeps the result a single point rather than a set; a caller wanting more
// can re-verify the suffix after the reported version. Collecting every
// divergence in one pass is a straightforward future improvement.
//
// It touches no storage and takes no Reader, so a stub Hasher is all its
// adversarial test vectors require.
//
// Returns CodeInvalidArgument if h is nil, and CodeDataLoss on any divergence —
// with a non-nil ChainResult describing it.
//
// Available options:
//   - None.
func VerifyChain(
	ctx context.Context, h wrapping.Hasher, entries []*Entry, head *wrapping.HashBlob,
) (*ChainResult, error) {
	panic("not implemented")
}
