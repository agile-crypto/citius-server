// Package key sketches the Provider interface additions and the KeyOrchestrator
// create flow for crash-safe key creation across heterogeneous backends.
//
// The central asymmetry the design turns on:
//
//   - SOFTWARE provider: key material is generated in-process and handed back to
//     us to store. It lives INSIDE our transaction boundary, so create = a single
//     local transaction (generate -> wrap -> persist -> commit). A crash before
//     commit discards the in-RAM material; nothing durable/external referenced it,
//     so the correct recovery is a client retry that regenerates. No orphan, no
//     reconciliation, no pending state.
//
//   - EXTERNAL KMS / HSM providers: the material lives in the backend, OUTSIDE our
//     transaction. It survives our crash as a potential orphan, so we cannot "just
//     regenerate". These use intent-first: commit a PENDING record (stamping a
//     correlation id we also write into the backend resource), then call the
//     provider, then flip to ACTIVE. A reconciler adopts-or-retries by querying
//     the provider for the correlation id.
//
// Recovery strategy on the external path is chosen from DeletionCost: HSM destroy
// is immediate (compensation cheap), KMS deletion is scheduled (prefer adopting
// the orphan forward over deleting and recreating).
package key

import (
	"context"
	"errors"
)

// ---------------------------------------------------------------------------
// Provider interface (additions for crash-safe creation)
// ---------------------------------------------------------------------------

type ProviderKind int

const (
	// ProviderSoftware generates material in-process; it is committed to OUR
	// storage in-transaction. Transactional, no external boundary.
	ProviderSoftware ProviderKind = iota
	// ProviderHSM keeps material in a PKCS#11 token. External; cheap immediate
	// destroy (C_DestroyObject) => compensation is viable.
	ProviderHSM
	// ProviderExternalKMS keeps material in AWS/GCP/Azure. External; scheduled,
	// costly deletion => prefer forward-adoption over compensation.
	ProviderExternalKMS
	// ProviderLoopback is a test double.
	ProviderLoopback
)

// Externalizes reports whether the backend retains the key material itself
// (true) versus handing it back for us to persist in-transaction (false). This
// single bit selects the whole create/recovery strategy.
func (k ProviderKind) Externalizes() bool { return k != ProviderSoftware }

type DeletionCost int

const (
	DeletionImmediate   DeletionCost = iota // HSM: destroy now, cheap
	DeletionScheduled                       // KMS: pending window, costly/slow
	DeletionUnsupported                     // software: nothing external to delete
)

// ProviderHandle is the backend's reference to the key (KMS ARN/key-id, PKCS#11
// object handle). Opaque to the orchestrator.
type ProviderHandle string

// ProvisionedKey is what CreateKey returns. For externalizing providers, Material
// is nil (the backend keeps it) and Handle is the backend reference. For the
// software provider, Material carries the ENVELOPE-WRAPPED private material for us
// to store, and Handle is a synthetic local reference.
type ProvisionedKey struct {
	Handle   ProviderHandle
	Material []byte // wrapped private material; nil when the backend retains it
	Public   []byte // public key for asymmetric specs
}

var (
	// ErrNotProvisioned means FindByCorrelation found no backend key for the id —
	// i.e. a prior CreateKey never landed.
	ErrNotProvisioned = errors.New("key: no backend key for correlation id")
	// ErrUnsupported is returned by providers that do not implement an operation
	// (e.g. software.FindByCorrelation — nothing lives outside the tx to find).
	ErrUnsupported = errors.New("key: operation unsupported for this provider")
)

// Provider abstracts a key-material backend. The three methods after CreateKey
// are the additions that make crash recovery possible for external backends.
type Provider interface {
	Kind() ProviderKind

	// CreateKey provisions material. correlationID MUST be stamped into the
	// backend resource atomically at creation (KMS Tags on CreateKey, PKCS#11
	// CKA_LABEL/CKA_ID) so a crashed create is findable. The software provider
	// ignores correlationID and returns wrapped Material for us to persist.
	CreateKey(ctx context.Context, spec KeySpec, correlationID string) (ProvisionedKey, error)

	// FindByCorrelation locates a key previously created with correlationID, for
	// reconciliation after a crash/ambiguous outcome. Returns ErrNotProvisioned
	// if none exists, ErrUnsupported for the software provider.
	FindByCorrelation(ctx context.Context, correlationID string) (ProvisionedKey, error)

	// Destroy removes the backend key (compensation). For KMS this SCHEDULES
	// deletion; callers should consult DeletionCost first.
	Destroy(ctx context.Context, handle ProviderHandle) error

	// DeletionCost lets the orchestrator choose adopt-forward vs delete-and-retry
	// without making a call.
	DeletionCost() DeletionCost
}

// ---------------------------------------------------------------------------
// Domain types (abbreviated — assume the real citius vocabulary)
// ---------------------------------------------------------------------------

type KeyState string

const (
	KeyPendingProvision KeyState = "pending_provision"
	KeyActive           KeyState = "active"
	KeyFailed           KeyState = "failed"
)

type KeySpec struct { /* algorithm, usage, policy ref, ... */ }

type Key struct {
	ID              string
	Provider        string
	Spec            KeySpec
	State           KeyState
	CorrelationID   string
	Handle          ProviderHandle
	Public          []byte
	WrappedMaterial []byte // populated only for the software provider
	Version         uint32 // optimistic lock
}

func (k *Key) GetPublicId() string { return k.ID }
func (k *Key) GetVersion() uint32  { return k.Version }

// ---------------------------------------------------------------------------
// KeyOrchestrator create flow
// ---------------------------------------------------------------------------

type CreateKeyRequest struct {
	Provider       string
	Spec           KeySpec
	IdempotencyKey string // client-supplied; doubles as the backend correlation id
	RequestHash    string
}

type KeyOrchestrator struct {
	w         Writer
	idem      IdempotencyStore
	providers ProviderRegistry
	repo      KeyRepository
	policy    RetryPolicy
	newID     func() string
}

// CreateKey dispatches on whether the selected provider externalizes its
// material. That single branch is the difference between "atomic local
// transaction, regenerate on crash" and "intent-first, reconcile on crash".
func (o *KeyOrchestrator) CreateKey(ctx context.Context, req CreateKeyRequest) (*Key, error) {
	prov := o.providers.Select(req.Provider)
	if prov.Kind().Externalizes() {
		return o.createExternalized(ctx, prov, req)
	}
	return o.createInTransaction(ctx, prov, req)
}

// createInTransaction handles the SOFTWARE provider. Generate, wrap, and persist
// all commit together. A crash before commit rolls back the material (which only
// ever existed in memory) AND the idempotency reservation, so the client's retry
// finds no record and regenerates — the correct, harmless recovery. There is no
// pending state and no reconciler involvement here by design.
func (o *KeyOrchestrator) createInTransaction(ctx context.Context, prov Provider, req CreateKeyRequest) (*Key, error) {
	var out *Key
	_, err := o.w.DoTx(ctx, o.policy, func(_ Reader, w Writer) error {
		// Reserve idempotency key in THIS tx: rolls back with the work on crash,
		// survives only on commit (so an ambiguous-commit retry returns the key
		// instead of regenerating).
		rec, reserved, err := o.idem.Reserve(ctx, w, req.IdempotencyKey, req.RequestHash)
		if err != nil {
			return err
		}
		if !reserved && rec.Status == IdemCompleted {
			out = decodeKey(rec.Response)
			return ErrIdempotentReplay
		}

		// Generate + envelope-wrap in-process; provider returns wrapped Material.
		pk, err := prov.CreateKey(ctx, req.Spec, "" /* correlationID unused */)
		if err != nil {
			return err
		}
		out = &Key{
			ID: o.newID(), Provider: req.Provider, Spec: req.Spec,
			State: KeyActive, Handle: pk.Handle,
			WrappedMaterial: pk.Material, Public: pk.Public, Version: 1,
		}
		// Material + metadata committed atomically. Nothing external to orphan.
		if err := w.Create(ctx, out); err != nil {
			return err
		}
		return o.idem.Complete(ctx, w, req.IdempotencyKey, IdemCompleted, encodeKey(out))
	})
	if errors.Is(err, ErrIdempotentReplay) {
		return out, nil
	}
	return out, err
}

// createExternalized handles KMS/HSM. Intent-first, so any crash is recoverable
// by querying the backend for the correlation id.
func (o *KeyOrchestrator) createExternalized(ctx context.Context, prov Provider, req CreateKeyRequest) (*Key, error) {
	correlationID := req.IdempotencyKey // stamped into the backend resource

	// 1. Commit the intent BEFORE any external call. OnConflict makes a client
	//    retry (same correlation id) reuse the existing intent instead of making
	//    a second key. If an ACTIVE record already exists, short-circuit to it.
	intent := &Key{
		ID: o.newID(), Provider: req.Provider, Spec: req.Spec,
		State: KeyPendingProvision, CorrelationID: correlationID, Version: 1,
	}
	if existing, done, err := o.reserveIntent(ctx, req, intent); err != nil {
		return nil, err
	} else if done {
		return existing, nil // already ACTIVE: ambiguous-commit / client retry
	}

	// 2. External call, correlation-tagged. On ANY error or timeout we do NOT
	//    know whether it landed — leave the intent PENDING and let the reconciler
	//    resolve it against the backend. Never assume failure means "no key".
	pk, err := prov.CreateKey(ctx, req.Spec, correlationID)
	if err != nil {
		return nil, err // intent stays PENDING; reconciler adopts-or-retries
	}

	// 3. Flip PENDING -> ACTIVE, version-guarded. If we crash between the backend
	//    create and this commit, the reconciler finds the PENDING intent, calls
	//    FindByCorrelation, and adopts the already-created key.
	if err := o.activate(ctx, intent, pk); err != nil {
		return nil, err
	}
	return intent, nil
}

// reconcilePending is the per-intent step of the level-triggered reconciler
// (swept for KeyPendingProvision rows older than a grace period). It asks the
// backend for ground truth instead of guessing.
func (o *KeyOrchestrator) reconcilePending(ctx context.Context, w Writer, intent *Key) error {
	prov := o.providers.Select(intent.Provider)
	pk, err := prov.FindByCorrelation(ctx, intent.CorrelationID)
	switch {
	case err == nil:
		// Create succeeded before the crash -> ADOPT it forward. No new key.
		return o.activateTx(ctx, w, intent, pk)

	case errors.Is(err, ErrNotProvisioned):
		// Never landed. Re-issue with the same correlation id if within budget;
		// otherwise fail. Compensation only matters if a *partial* backend
		// artifact might exist, and its viability depends on DeletionCost:
		//   DeletionImmediate  (HSM) -> Destroy the orphan cheaply, then retry.
		//   DeletionScheduled  (KMS) -> prefer re-driving forward; schedule
		//                                deletion only as a last resort.
		return o.retryOrFail(ctx, w, intent, prov.DeletionCost())

	default:
		return err // transient backend error; try again next sweep
	}
}

// ---------------------------------------------------------------------------
// Helpers / collaborators (interfaces only)
// ---------------------------------------------------------------------------

func (o *KeyOrchestrator) reserveIntent(ctx context.Context, req CreateKeyRequest, intent *Key) (existing *Key, done bool, err error) {
	// Reserve idempotency + upsert the PENDING intent in one tx; if an ACTIVE key
	// already exists for this correlation id, return it with done=true.
	panic("impl: idem.Reserve + repo.CreatePendingOnConflict + load-if-active")
}

func (o *KeyOrchestrator) activate(ctx context.Context, intent *Key, pk ProvisionedKey) error {
	_, err := o.w.DoTx(ctx, o.policy, func(_ Reader, w Writer) error {
		return o.activateTx(ctx, w, intent, pk)
	})
	return err
}

func (o *KeyOrchestrator) activateTx(ctx context.Context, w Writer, intent *Key, pk ProvisionedKey) error {
	intent.Handle, intent.Public, intent.State = pk.Handle, pk.Public, KeyActive
	v := intent.Version
	rows, err := w.Update(ctx, intent, []string{"Handle", "Public", "State"}, nil, WithVersion(&v))
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrStaleState // concurrent reconcile won; fine
	}
	return nil
}

func (o *KeyOrchestrator) retryOrFail(ctx context.Context, w Writer, intent *Key, cost DeletionCost) error {
	panic("impl: bump attempt count; re-issue CreateKey or mark KeyFailed (+ compensate per cost)")
}

// External collaborators assumed from the storage-layer sketch.
type (
	Writer           interface{ /* DoTx, Create, Update(...) (int, error), ... */ }
	Reader           interface{}
	RetryPolicy      struct{}
	IdempotencyStore interface{}
	KeyRepository    interface{}
	ProviderRegistry interface{ Select(name string) Provider }
)

const IdemCompleted = "completed"

var (
	ErrIdempotentReplay = errors.New("key: idempotent replay")
	ErrStaleState       = errors.New("key: stale version")
)

func WithVersion(*uint32) any { return nil }
func decodeKey([]byte) *Key   { return nil }
func encodeKey(*Key) []byte   { return nil }
