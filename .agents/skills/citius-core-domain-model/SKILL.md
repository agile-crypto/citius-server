---
name: citius-core-domain-model
description: "Use when planning, designing or reviewing Citius features that mention Scope, Primitive, Template, Policy, Key, KeyVersion, Provider, properties, custody or transfer. Gives the core's terms, aggregate ownership and invariants with source evidence."
---

# citius-core domain model

## Use and source of truth

Read this before deciding where a feature belongs or what its terms mean.
Evidence is the `citius-core` default branch; code wins over older plans and wiki prose.
The companion `citius-core-conventions` covers imports, checks, conversions and security rules.
Cites are `repo/path` (symbol), relative to the Citius workspace; grep the symbol before relying on one.
Do not call an API/proto field, interface or design proposal "implemented" without tracing its consumer.

## Ubiquitous language

| Term | Current meaning; not interchangeable with | Owning evidence |
|---|---|---|
| **Primitive** | A cryptographic family grouping caller scopes; not an algorithm, provider capability or permission. Root `primitive.go` lists the valid families; Unknown=0 is unspecified. | `citius-core/primitive.go` (`PrimitiveUnknown`) |
| **Scope** | The caller's operational input contract, independent of the concrete algorithm chosen by policy. Each scope belongs to one primitive; not a policy grant or security strength. | `citius-core/scope.go` (`ListScopes`) |
| **ScopeSpecification** | Scope plus universal, primitive-specific and additional property requirements. A request filter and the effective contract stored on a version; not provider configuration. | `citius-core/scope_specification.go` (`ScopeSpecification`, `NewScopeSpecification`) |
| **Template** | Immutable catalog reference data describing typed AlgorithmDetails, scoped capabilities, properties and status. Not a key, provider or persistent aggregate. | `citius-core/template/template.go` (`Template`); `citius-core/template/doc.go` |
| **Policy** | A named governance document deciding allowed templates/operations and placement constraints. Not RBAC, a caller identity or an algorithm implementation. | `citius-core/policy/doc.go`; `citius-core/policy/policy.go` (`Policy.stored`) |
| **Key** | Aggregate root with stable public ID/name, governing policy, primitive, current-version pointer, labels and lifecycle. Not the material blob or a particular algorithm version. | `citius-core/key/key.go` (`Key`); `citius-core/proto/store/key.proto` (`Key`) |
| **KeyVersion** | Child entity (`key.Version` embedding store.KeyVersion): numbered material, template, provider instance, full scope specification, provenance and state. Not an independent aggregate. | `citius-core/key/key_version.go` (`Version`); `citius-core/key/repository.go` (`WriteOnlyRepository`) |
| **Provider** | A runtime Backend instance identified by Name(), with a provider-family Type() and optional capabilities. Not a template, a trust guarantee or a persisted configuration record. | `citius-core/provider/backend.go` (`Backend`); `citius-core/provider/registry.go` |
| **Provider Instance record** | StoredProviderInstance wrapped by provider.Instance: public ID, name, provider type and opaque config. Separate from the registered Backend object. | `citius-core/provider/instance.go` (`Instance`); `citius-core/proto/store/provider_instance.proto` (`StoredProviderInstance`) |
| **Properties** | Algorithm characteristics/requirements, implementation characteristics/requirements, and provenance are different axes. A true template FipsApproved does not certify the holding module. | `citius-core/security_properties.go`; `citius-core/provider_requirements.go` (`MaxFIPS140Level`); `citius-core/service/key/key_provider_requirements_test.go` |
| **Custody** | Which provider instance holds/interprets a version's material and meets placement constraints. Database location and metadata read permission do not prove custody or key export authority. | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.custody`); `citius-core/proto/store/key.proto` (`KeyVersion`) |
| **Transfer** | Source Emit and target Accept channels intersected for the version/algorithm; not a provider's standalone migration-strategy flag. | `citius-core/provider/transfer.go` (`Channels`); `citius-core/service/key/transfer_plan.go` (`transferFeasibility`) |

## Scope families

Root `scope.go` lists every valid scope by primitive; zero/Unknown is not a creation scope.
Use named domain constants and the typed proto conversion, never cast a global Scope integer into a per-primitive proto enum.

| Primitive | Scope variants / caller distinctions |
|---|---|
| Signature | Standard message; WithContext message; Prehashed digest; PrehashedWithContext digest |
| AEAD | Standard nonce/AAD; Deterministic; Streaming |
| MAC | Standard; Streaming |
| KEM | Standard; Hybrid |
| KeyAgreement | Standard; Hybrid |
| KDF | ExtractExpand; Password; Agreement; Counter; TLS; Gost; Vendor |
| Hash | Standard; Xof |
| KeyWrapping | Standard; WithPadding |
| SymmetricCipher | Block; Stream |
| DiskEncryption | Standard |
| GenericSecret | Standard |

Evidence: `citius-core/primitive.go` (`Primitive.ListScopes`); `citius-core/scope.go` (`ScopeUnknown`, `Scope.ToProto`, `ScopeFromProto`).
Vocabulary coverage is not operation implementation. Several application methods still return CodeNotImplemented.
Transform keeps exact scope, not merely primitive; a standard-signature key cannot transform into a prehashed key.
Evidence: `citius-core/service/key/key_orchestrator_impl.go` (`validateTransformScope`, `keyOrchestrator.RotateKey`); `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.GenerateMAC`).

## Property semantics and selection

| Property axis | Semantics | Evidence |
|---|---|---|
| Universal algorithm security | Strength bits and NIST level are minimum filters; NistStatus is exact equality when set. QuantumSafe/FipsApproved preserve nil versus stated false; requested true requires reported true, false/absent does not require false. | `citius-core/security_properties.go`; `citius-core/template/matcher.go` (`securityPropertiesMatch`); `citius-core/scope_specification_test.go` (`TestScopeSpecification_SecurityPropertiesKeepPresence`) |
| Primitive properties | Signature non-malleability/determinism, AEAD nonce-misuse resistance, agreement forward secrecy, KDF memory-hardness. Properties must belong to the scope's primitive. | `citius-core/primitive_properties.go` (`PrimitiveSpecificProperties`); `citius-core/scope_specification.go` (`NewScopeSpecification`) |
| Additional properties | Every requested key/value must match the template; not an untyped provider-credential/config escape hatch. | `citius-core/template/matcher.go` (`additionalPropertiesMatch`); `citius-core/scope_specification.go` (`ScopeSpecification.AdditionalProps`) |
| Accepted digest hashes | Ordered per-version list on prehashed signature scope. Request list must be a subset of template's; empty request stores template's list; digest operation checks membership. | `citius-core/primitive_properties.go` (`SignatureProperties`); `citius-core/service/key/key_orchestrator_impl.go` (`resolveDigestHashes`); `citius-core/service/crypto/crypto_orchestrator_impl.go` (`validateDigestHash`) |
| ProviderRequirements | True hard booleans are mandatory; minimum FIPS level 1–4 also needs certification; hardware acceleration is a soft preference. Zero means no requirement. Request/policy merge by OR/max. | `citius-core/provider_requirements.go` (`MaxFIPS140Level`, `ProviderRequirements.Merge`) |
| ImplementationProperties | Instance-reported evidence, not an independently verified certificate. Missing property fails a requirement; no-known-CVE also needs no listed unpatched CVEs. | `citius-core/provider/backend.go`; `citius-core/provider/match.go` (`Unmet`); `citius-core/provider/match_internal_test.go` (`TestSatisfies_noKnownCVE_rejectsListedCVEs`) |
| ApprovedGeneration | Policy-only requirement for placement plus material history. A certified target alone cannot turn nonapproved kept material into an approved lineage. | `citius-core/provider_requirements.go` (`ProviderRequirements`); `citius-core/service/key/key_provenance.go` (`requireKeptLineage`) |

Selection is policy-allowed templates ∩ scope/property match ∩ templates an eligible provider serves.
Policy order breaks the template tie. Within the selected template, only requested provider preferences rank, then registration order.
An explicit provider pin never silently falls back. Request placement constraints are discarded after creation (transform uses policy requirements only); persistent ones belong in policy.
Evidence: `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.pickTemplate`, `keyOrchestrator.TransformKey`); `citius-core/provider/match.go` (`Rank`).

## Aggregate, identity and policy boundaries

| Boundary | Planning invariant / current caveat | Evidence |
|---|---|---|
| Key versus Version | Initial root/version persistence is atomic; append is current+1 and advances the parent atomically. Template/provider/material/scope belong on Version, not Key. | `citius-core/key/repository.go` (`WriteOnlyRepository`); `citius-core/key/key_version.go` (`NewVersion`) |
| Root versus version state | Root ACTIVE permits new protection; ACTIVE/SUSPENDED/DEACTIVATED permit receiving historical protection. Version.State is stored but not consulted by current crypto guards. | `citius-core/key/key.go` (`Key.CanPerformOriginatingCrypto`, `Key.CanPerformReceivingCrypto`); `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.Sign`) |
| Policy identity | Policy has PublicID and Name; Enforcer/repository lookup is by name. Key.PolicyID is passed to named policy evaluation, so do not assume the field contains a pol_ public ID. | `citius-core/policy/policy.go` (`Policy.PublicID`); `citius-core/policy/repository.go` (`Repository`); `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.Sign`) |
| Provider identity | Backend.Name is the registry instance key stored in KeyVersion.provider_id. Backend.Type is a family string; API ProviderInfo.provider_type is a separate classification. A target provider-type search compares Backend.Type. | `citius-core/proto/store/key.proto` (`KeyVersion`); `citius-core/provider/backend.go` (`Backend`); `citius-core/service/key/key_migrate.go` (`keyOrchestrator.firstMigrationTarget`) |
| Policy version | Stored version is a decimal string; Enforcer creates 1 and increments on update. Positive expectedVersion is best-effort, not atomic CAS; zero is last-writer-wins. | `citius-core/policy/policy.go` (`Policy.Version`); `citius-core/policy/enforcer.go` (`Enforcer.UpdatePolicy`) |
| Governed versus bypass | Named policy plus absent/empty template or operation section denies. Empty policy name explicitly bypasses; Noop evaluator permits everything. Nil candidate list means bypass, empty restricted list means no template. | `citius-core/policy/enforcer.go` (`Enforcer.ValidateOperation`); `citius-core/policy/simple_evaluator.go` (`SimpleRulesEvaluator.AllowsOperation`); `citius-core/template/registry.go` (`AllTemplates`) |

These contexts are isolated; use application `service/` for their conjunction, not horizontal domain imports.
The depguard rules in `citius-core/.golangci.yml` deny sibling-context imports.
Policy evaluator and manager are separate roles; current orchestrators still accept full Engine, an existing dependency gap.
Evidence: `citius-core/service/doc.go`; `citius-core/policy/engine.go` (`Evaluator`, `Engine`); `citius-core/service/key/key_orchestrator_impl.go` (`NewOrchestrator`).

## Extractability, origin and custody changes

| Concept | Meaning and current behavior | Evidence |
|---|---|---|
| Extractability | `KeyVersion.extractable` (field 15) is the live boolean: may this version's material leave its provider in plaintext, as a stored payload or an export. New material takes it from the provider's transfer advertisement for the algorithm; kept material keeps it only if the source had it and the new holder still releases material. Once false it stays false. Metadata and ValidateMigration report it. | `citius-core/proto/store/key.proto` (`KeyVersion.extractable`); `citius-core/service/key/key_provenance.go` (`generatedProvenance`, `keptProvenance`); `citius-core/service/key/key_metadata.go` (`Metadata`) |
| Origin | `KeyVersion.origin` (field 16, store `KeyOrigin`) records kind GENERATED/RETAINED/TRANSFERRED, source version, source provider and channel. Public origin follows strictly decreasing source-version links to the first creation; transfer is not new generation. | `citius-core/proto/store/key.proto` (`KeyOriginKind`, `KeyOrigin`); `api/proto/types/common.proto` (`KeyOrigin`); `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.materialOrigin`) |
| ApprovedLineage | `KeyVersion.approved_lineage` (field 17). New material takes advertised provider certification; kept material retains lineage only if source lineage and target certification both hold. Loss cannot be undone by moving the same bytes back. | `citius-core/service/key/key_provenance.go` (`keptProvenance`); `citius-core/service/key/key_provenance_test.go` |
| Per-key provider evidence | Provider `GenerateKeyRequest` carries only the algorithm, and `GenerateKeyResponse` reports no per-key extractability or generation evidence. The core infers both from the instance's advertisement (a TODO in `generatedProvenance`). Do not design on provider-attested per-key attributes. | `citius-provider-go/gen/provider/key_management.pb.go` (`GenerateKeyResponse`); `citius-core/service/key/key_provenance.go` (`generatedProvenance`) |
| Stored-payload channel | Self-contained recorded private encoding in source emit and target accept; requires an extractable version. Opaque handle bytes must not be assumed transferable. | `citius-core/provider/transfer.go` (`Channels`); `citius-core/service/key/transfer_plan.go` (`sourceFeasibility`) |
| Plaintext / wrapped channels | Plaintext shares an export/import encoding and requires an extractable version; wrapped shares a mechanism. Certified FIPS level 3/4 or unknown level closes stored/plaintext channels. Wrapped execution remains unimplemented. | `citius-core/provider/transfer.go` (`TransferOf`); `citius-core/service/key/transfer_plan.go` (`targetFeasibility`); `citius-core/service/key/key_migrate.go` (`keyOrchestrator.MigrateKey`) |
| Transform | Changes algorithm template/properties on the same provider, keeping exact scope. Default generates material; retain needs an explicit template with compatible key material and copies the whole stored response. | `citius-core/service/key/key_orchestrator_impl.go` (`keyOrchestrator.TransformKey`, `retainedKeyMaterial`) |
| Migrate | Changes provider custody, keeping template/full scope and old versions. Provider-switch copies bytes; rekey/archive generates fresh target material. Other strategies return CodeNotImplemented. | `citius-core/service/key/key_migrate.go` (`keyOrchestrator.MigrateKey`) |
| ValidateMigration | Side-effect-free report of the same admission checks and implementation availability; recommends switch, else archive. It is not a committed migration or a promise of future provider success. | `citius-core/service/key/key_migrate_validate_test.go`; `citius-core/service/key/key_migrate_validate.go` (`keyOrchestrator.ValidateMigration`) |

Historical signatures/ciphertexts refer to their original version/provider/template/output; new protection uses current version.
Rekey may change public key and compatibility with relying parties. Archive is an old version of the same key, not another aggregate.
Evidence: `citius-core/service/key/key_migrate.go` (`keyOrchestrator.MigrateKey`); `citius-core/service/crypto/crypto_orchestrator_impl.go` (`cryptoOrchestrator.Verify`).

Stored schema: read field numbers from `citius-core/proto/store/*.proto`, not from plans.
No store proto declares `reserved` numbers; `Key` skips number 7 without reserving it.
When removing a stored field, reserve its number and name; do not assign an unreserved gap without checking history.

## Before planning a feature

1. State the caller contract, owning context and operation in this vocabulary; separate algorithm intent, governance, custody and authorization.
2. State root versus version changes and which historical artifacts must remain usable. Name exact scope and material-preservation requirements.
3. Trace request/spec → policy/template/provider ports → side effect → repository → metadata mapping, with source evidence at each boundary.
4. Specify absent/empty/unknown/false defaults, exact domain code, capability failure and no-side-effect rejection cases.
5. Check consumed generated proto fields against their source and consumer; the generated module version pinned in go.mod may differ from the proto source on main.
6. Record which invariants are tests, adapter obligations or review-only; plan negative controls, cloning/presence and provider interop tests.
7. For provider-held keys, treat identity binding, applied constraints, destruction, compensation and audit as explicit missing work, not implicit guarantees.

