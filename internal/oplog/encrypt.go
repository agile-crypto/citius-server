package oplog

import (
	"context"

	"github.com/agile-crypto/citius-server/internal/wrapping"
)

// Encrypt seals the entry's operations into its ciphertext under keyName.
//
// The order is encode-then-encrypt: the operations are proto-encoded by
// [MarshalOperations], and those bytes are what the wrapper encrypts. The
// resulting [wrapping.CiphertextBlob] is taken apart across the entry's AEAD
// columns, so the row carries everything [Entry.Decrypt] needs later.
//
// The entry's position is bound into the AAD (see [Entry.aad]), which is what
// makes a ciphertext lifted from one entry fail to open in another. That
// protection is independent of the chain and covers a different adversary: the
// chain hash is unkeyed, so a party with write access to the table can transplant
// a ciphertext and recompute a consistent hash, but cannot forge the AAD binding
// without the encryption key.
//
// It must be called before [Entry.ComputeHash], which hashes the ciphertext.
//
// Returns CodeInvalidArgument if w is nil or keyName is empty, and CodeWrapping
// if the wrapper fails to encrypt.
//
// Available options:
//   - None.
func (e *Entry) Encrypt(ctx context.Context, w wrapping.AEADWrapper, keyName string) error {
	panic("not implemented")
}

// Decrypt opens the entry's ciphertext and restores its operations in place.
//
// The blob handed to the wrapper is reassembled from the entry's own AEAD
// columns by [Entry.CiphertextBlob], so the key name and version are the ones
// the entry was written under — an entry written under a since-retired key
// version stays readable without any special handling.
//
// Returns CodeInvalidArgument if w is nil, and CodeDataLoss if the payload does
// not authenticate or does not decode. A payload that will not open is a
// data-integrity event, never a caller mistake: the wrapper reports the generic
// CodeUnwrapping and this method translates it at the audit boundary (§7.10).
//
// Available options:
//   - None.
func (e *Entry) Decrypt(ctx context.Context, w wrapping.AEADWrapper) error {
	panic("not implemented")
}

// aad builds the additional authenticated data binding a ciphertext to this
// entry's position and to its claim about when it happened.
//
//	aad = 0x02 ‖ lp(domain) ‖ be64(version) ‖ be64(create_time_ns)
//
// The AAD is the keyed half of the entry's protection, so it carries exactly the
// fields a table-writing adversary without the key could otherwise lie about
// convincingly: position, and time. Everything else is covered by the chain
// alone, which such an adversary can recompute.
//
// `prev_hash` is deliberately absent. It would bind a ciphertext to its chain
// context, but re-chaining changes `prev_hash` for every entry after the one that
// moved — so including it would turn a re-wrap of one entry into a
// decrypt-and-re-encrypt of the entire suffix, rather than a rehash of it. Since
// (domain, version) is already unique, excluding it costs nothing in transplant
// resistance.
//
// `update_time_ns` is absent for a related reason: a re-wrap must be able to open
// what it is re-wrapping without first reproducing a timestamp the re-wrap is
// itself about to change.
//
// The same AAD must be reproduced byte for byte at decryption, which makes
// domain, version and create_time_ns immutable once written.
func (e *Entry) aad() []byte {
	panic("not implemented")
}
