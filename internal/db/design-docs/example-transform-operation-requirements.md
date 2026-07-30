# Transform Operation — Requirements

Concurrency and consistency requirements for `KeyOrchestrator.Transform` (append a
new key version under the key's current policy). Companion to `README.md`.

## Workflow

1. Read key metadata → policy id (captures the key's optimistic **version**).
2. Select algorithm template: external **policy engine** returns allowed templates;
   **template registry** picks one from the allowed set.
3. Read the key's latest version → provider.
4. Provider creates the new version (key material) in the selected backend.
5. Persist the new version **and** advance the key's last-version pointer.

Steps 2–4 touch external systems; the read at step 1 must stay valid through step 5.

## Requirements

| # | Requirement | Failure prevented | Mechanism | Scope |
|---|---|---|---|---|
| R1 | Version insert + last-version update commit atomically | Torn multi-table write (version with no pointer) | one `DoTx` (both tables in-DB) | intra-DB |
| R2 | Guard step-5 key update on the version read at **step 1** | Write-skew: version built under policy P1 committed after a concurrent re-bind to P2 | explicit `WithVersion(key@step1)` → `ErrStaleKey` | key aggregate |
| R3 | Reject a second insert of the same version number | Duplicate-version race (two transforms both compute N+1) | unique `(key_id, version_number)` (natural-key guard) | version row |
| R4 | Write the new version **intent-first**, correlation-tagged, before step 4 | Dual-write: orphaned version in the external backend after a crash between step 4 and step 5 | intent row + reconcile by correlation id | external KMS/HSM only (software provider collapses it) |
| R5 | Emit "version created" as an in-tx oplog entry, not a direct broker call | Dual-write on event publication | `WithOplog` in the step-5 transaction | audit/CDC |
| R6 | Ordered audit stream + write-time serialization of same-key writers | Interleaved oplog entries for one key | oplog **ticket** (per aggregate) — *orthogonal to R2, not a substitute* | oplog stream |
| R7 | Detect that the external policy's **meaning** changed (same id, different allowed set) | TOCTOU across the external policy engine — invisible to every DB lock | capture the policy **decision** version/etag at step 2, re-validate at commit; **or** background compliance reconciliation | **OPEN — decide** |

## Interface contract (KeyRepository)

- `GetKey(ctx, r, keyID) (*Key, error)` returns the aggregate **including its
  Version** — this is the read of the read-modify-write.
- `AddKeyVersion(ctx, w, key *Key, nv *KeyVersion) error` takes the **read
  aggregate** (so the step-1 version rides with it), guards on `key.Version`
  **unconditionally**, and returns `ErrStaleKey` on mismatch.
  - **No opt-in optimistic-lock option.** The guard is intrinsic to appending a
    version, not a toggle a caller can forget.
  - Exception: a thin API boundary that only holds an ETag may use
    `AddKeyVersion(ctx, w, keyID string, expectedVersion uint32, nv *KeyVersion)`.

## Retry semantics

- **`ErrStaleKey` is NOT in the `DoTx` retryable set** for this operation. The
  step-2 template decision depends on the step-1 policy read, so a stale key means
  the decision may be stale. Retry re-runs the **whole workflow from step 1**
  (re-read, re-query policy, re-select, re-provision, re-persist) at the
  orchestrator level — not just the step-5 write.
- The step-5 transaction is **short** and must **not span the step-4 provider
  call**. The version, not a held transaction, bridges the step-1 read and the
  step-5 write.
- **Do not re-read the key inside the step-5 transaction** — comparing the current
  version against itself always succeeds and silently defeats R2.
- A retry that re-provisions (step 4) may leave the previous version orphaned →
  handled by R4's correlation reconciliation.

## Open item

**R7 must be decided explicitly.** DB optimistic locking reaches only as far as the
DB: a key re-pointed to a different `policy_id` bumps the key row (caught by R2),
but the external policy engine changing what an unchanged `policy_id` *allows* does
not. Choose per-decision re-validation (stronger, adds a step-5 check against the
policy engine) or accept a staleness window with background reconciliation.
