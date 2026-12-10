---
name: citius-core-domain-model
description: "Use when planning, designing or reviewing Citius features that mention Scope, Primitive, Template, Policy, Key, KeyVersion, Provider, properties, custody or transfer. Gives the current ubiquitous language, aggregate ownership and invariants with source-line evidence, and distinguishes shipped behavior from unfinished contracts."
---

# citius-core domain model

## Use and source of truth

Read this before deciding where a feature belongs or what its terms mean.
Snapshot: core HEAD `2d50ccb` plus uncommitted check changes; code wins over older plans.
The companion `citius-core-conventions` covers imports, checks, conversions and security rules.
Evidence paths are relative to the Citius workspace; all cited locations were checked with grep -n.
Do not call an API/proto field, interface or design proposal "implemented" without tracing its consumer.

## Ubiquitous language

| Term | Current meaning; not interchangeable with | Owning evidence |
|---|---|---|
| **Primitive** | A cryptographic family grouping caller scopes; not an algorithm, provider capability or permission. Root defines 11 valid families; Unknown=0 is unspecified. | `citius-core/primitive.go:3`; `citius-core/primitive.go:9` |
| **Scope** | The caller's operational input contract, independent of the concrete algorithm chosen by policy. Each scope belongs to one primitive; not a policy grant or security strength. | `citius-core/scope.go:5`; `citius-core/scope.go:125` |
| **ScopeSpecification** | Scope plus universal, primitive-specific and additional property requirements. A request filter and the effective contract stored on a version; not provider configuration. | `citius-core/scope_specification.go:11`; `citius-core/scope_specification.go:42` |
| **Template** | Immutable catalog reference data describing typed AlgorithmDetails, scoped capabilities, properties and status. Not a key, provider or persistent aggregate. | `citius-core/template/template.go:12`; `citius-core/template/doc.go:6` |
| **Policy** | A named governance document deciding allowed templates/operations and placement constraints. Not RBAC, a caller identity or an algorithm implementation. | `citius-core/policy/doc.go:4`; `citius-core/policy/policy.go:16` |
| **Key** | Aggregate root with stable public ID/name, governing policy, primitive, current-version pointer, labels and lifecycle. Not the material blob or a particular algorithm version. | `citius-core/key/key.go:20`; `citius-core/proto/store/key.proto:114` |
| **KeyVersion** | Child entity (`key.Version` embedding store.KeyVersion): numbered material, template, provider instance, full scope specification, provenance and state. Not an independent aggregate. | `citius-core/key/key_version.go:16`; `citius-core/key/repository.go:76` |
| **Provider** | A runtime Backend instance identified by Name(), with a provider-family Type() and optional capabilities. Not a template, a trust guarantee or a persisted configuration record. | `citius-core/provider/backend.go:58`; `citius-core/provider/registry.go:39` |
| **Provider Instance record** | StoredProviderInstance wrapped by provider.Instance: public ID, name, provider type and opaque config. Separate from the registered Backend object. | `citius-core/provider/instance.go:9`; `citius-core/proto/store/provider_instance.proto:10` |
| **Properties** | Algorithm characteristics/requirements, implementation characteristics/requirements, and provenance are different axes. A true template FipsApproved does not certify the holding module. | `citius-core/security_properties.go:5`; `citius-core/provider_requirements.go:13`; `citius-core/service/key_provider_requirements_test.go:99` |
| **Custody** | Which provider instance holds/interprets a version's material and meets placement constraints. Database location and metadata read permission do not prove custody or key export authority. | `citius-core/service/key_orchestrator_impl.go:184`; `citius-core/proto/store/key.proto:54` |
| **Transfer** | Source Emit and target Accept channels intersected for the version/algorithm; not a provider's standalone migration-strategy flag. | `citius-core/provider/transfer.go:15`; `citius-core/service/transfer_plan.go:39` |

## Scope families

Root currently has 28 valid scopes; zero/Unknown is not a creation scope.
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

Evidence: `citius-core/primitive.go:63`; `citius-core/scope.go:13`; `citius-core/scope.go:206`; `citius-core/scope.go:218`.
Vocabulary coverage is not operation implementation. Several application methods still return CodeNotImplemented.
Transform keeps exact scope, not merely primitive; a standard-signature key cannot transform into a prehashed key.
Evidence: `citius-core/service/key_orchestrator_impl.go:552`; `citius-core/service/crypto_orchestrator_impl.go:800`.

## Property semantics and selection

| Property axis | Semantics | Evidence |
|---|---|---|
| Universal algorithm security | Strength bits and NIST level are minimum filters; NistStatus is exact equality when set. QuantumSafe/FipsApproved preserve nil versus stated false; requested true requires reported true, false/absent does not require false. | `citius-core/security_properties.go:9`; `citius-core/template/matcher.go:98`; `citius-core/scope_specification_test.go:176` |
| Primitive properties | Signature non-malleability/determinism, AEAD nonce-misuse resistance, agreement forward secrecy, KDF memory-hardness. Properties must belong to the scope's primitive. | `citius-core/primitive_properties.go:22`; `citius-core/scope_specification.go:47` |
| Additional properties | Every requested key/value must match the template; not an untyped provider-credential/config escape hatch. | `citius-core/template/matcher.go:212`; `citius-core/scope_specification.go:15` |
| Accepted digest hashes | Ordered per-version list on prehashed signature scope. Request list must be a subset of template's; empty request stores template's list; digest operation checks membership. | `citius-core/primitive_properties.go:102`; `citius-core/service/key_orchestrator_impl.go:228`; `citius-core/service/crypto_orchestrator_impl.go:915` |
| ProviderRequirements | True hard booleans are mandatory; minimum FIPS level 1–4 also needs certification; hardware acceleration is a soft preference. Zero means no requirement. Request/policy merge by OR/max. | `citius-core/provider_requirements.go:13`; `citius-core/provider_requirements.go:30`; `citius-core/provider_requirements.go:49` |
| ImplementationProperties | Instance-reported evidence, not an independently verified certificate. Missing property fails a requirement; no-known-CVE also needs no listed unpatched CVEs. | `citius-core/provider/backend.go:147`; `citius-core/provider/match.go:109`; `citius-core/provider/match_internal_test.go:79` |
| ApprovedGeneration | Policy-only requirement for placement plus material history. A certified target alone cannot turn nonapproved kept material into an approved lineage. | `citius-core/provider_requirements.go:23`; `citius-core/service/key_provenance.go:71` |

Selection is policy-allowed templates ∩ scope/property match ∩ templates an eligible provider serves.
Policy order breaks the template tie. Within the selected template, only requested provider preferences rank, then registration order.
An explicit provider pin never silently falls back. Request placement constraints are discarded after creation; persistent ones belong in policy.
Evidence: `citius-core/service/key_orchestrator_impl.go:72`; `citius-core/service/key_orchestrator_impl.go:120`; `citius-core/provider/match.go:169`; `citius-core/types.go:77`.

## Aggregate, identity and policy boundaries

| Boundary | Planning invariant / current caveat | Evidence |
|---|---|---|
| Key versus Version | Initial root/version persistence is atomic; append is current+1 and advances the parent atomically. Template/provider/material/scope belong on Version, not Key. | `citius-core/key/repository.go:37`; `citius-core/key/repository.go:59`; `citius-core/key/key_version.go:54` |
| Root versus version state | Root ACTIVE permits new protection; ACTIVE/SUSPENDED/DEACTIVATED permit receiving historical protection. Version.State is stored but not consulted by current crypto guards. | `citius-core/key/key.go:109`; `citius-core/key/key.go:120`; `citius-core/service/crypto_orchestrator_impl.go:125` |
| Policy identity | Policy has PublicID and Name; Enforcer/repository lookup is by name. Key.PolicyID is passed to named policy evaluation, so do not assume the field contains a pol_ public ID. | `citius-core/policy/policy.go:52`; `citius-core/policy/repository.go:8`; `citius-core/service/crypto_orchestrator_impl.go:138` |
| Provider identity | Backend.Name is the registry instance key stored in KeyVersion.provider_id. Backend.Type is a family string; API ProviderInfo.provider_type is a separate classification. A target provider-type search compares Backend.Type. | `citius-core/proto/store/key.proto:54`; `citius-core/provider/backend.go:58`; `citius-core/service/key_migrate.go:391` |
| Policy version | Stored version is a decimal string; Enforcer creates 1 and increments on update. Positive expectedVersion is best-effort, not atomic CAS; zero is last-writer-wins. | `citius-core/policy/policy.go:63`; `citius-core/policy/engine.go:50` |
| Governed versus bypass | Named policy plus absent/empty template or operation section denies. Empty policy name explicitly bypasses; Noop evaluator permits everything. Nil candidate list means bypass, empty restricted list means no template. | `citius-core/policy/enforcer.go:161`; `citius-core/policy/simple_evaluator.go:39`; `citius-core/template/registry.go:21` |

These contexts are isolated; use application `service/` for their conjunction, not horizontal domain imports.
Policy evaluator and manager are separate roles; current orchestrators still accept full Engine, an existing dependency gap.
Evidence: `citius-core/service/doc.go:3`; `citius-core/policy/engine.go:12`; `citius-core/service/crypto_orchestrator_impl.go:25`.

## Exportability, origin and custody changes

| Concept | Meaning and current behavior | Evidence |
|---|---|---|
| Exportability | Ordered NONE < WRAPPED < PLAINTEXT; UNSPECIFIED grants no permission. Old extractable field is reserved, not an active boolean. Current provenance helpers produce only NONE/PLAINTEXT. | `api/proto/types/common.proto:207`; `citius-core/proto/store/key.proto:63`; `citius-core/service/key_provenance.go:26` |
| Origin | Stored GENERATED/RETAINED/TRANSFERRED records how a version got material. Public origin follows decreasing source-version links to first creation; transfer is not new generation. | `citius-core/proto/store/key.proto:82`; `citius-core/service/key_orchestrator_impl.go:328` |
| ApprovedLineage | New material takes advertised provider certification; kept material retains lineage only if source lineage and target certification both hold. Loss cannot be undone by moving the same bytes back. | `citius-core/service/key_provenance.go:39`; `citius-core/service/key_provenance.go:52`; `citius-core/service/key_provenance_test.go:50` |
| GeneratedInProvider | Separate per-key evidence field, not implied by a GENERATED origin. Provider Go response has it, but core's generated/kept helpers do not consume/set it. | `citius-provider-go/gen/provider/key_management.pb.go:140`; `citius-core/service/key_provenance.go:39` |
| Stored-payload channel | Self-contained recorded private encoding in source emit and target accept; requires PLAINTEXT. Opaque handle bytes must not be assumed transferable. | `citius-core/provider/transfer.go:16`; `citius-core/service/transfer_plan.go:65` |
| Plaintext / wrapped channels | Plaintext shares an export/import encoding; wrapped shares a mechanism. Certified FIPS level 3/4 or unknown level closes stored/plaintext channels. Wrapped execution remains unimplemented. | `citius-core/provider/transfer.go:66`; `citius-core/service/transfer_plan.go:92`; `citius-core/service/key_migrate.go:264` |
| Transform | Changes algorithm template/properties on the same provider, keeping exact scope. Default generates material; retain needs explicit compatible typed key shape and copies whole stored response. | `citius-core/service/key_orchestrator_impl.go:552`; `citius-core/service/key_orchestrator_impl.go:575`; `citius-core/service/key_orchestrator_impl.go:630` |
| Migrate | Changes provider custody, keeping template/full scope and old versions. Provider-switch copies bytes; rekey/archive generates fresh target material. Other strategies are not implemented. | `citius-core/service/key_migrate.go:133`; `citius-core/service/key_migrate.go:170`; `citius-core/service/key_migrate.go:264` |
| ValidateMigration | Side-effect-free report of the same admission checks and implementation availability; recommends switch, else archive. It is not a committed migration or a promise of future provider success. | `citius-core/service/key_migrate_validate_test.go:27`; `citius-core/service/key_migrate_validate.go:196` |

Historical signatures/ciphertexts refer to their original version/provider/template/output; new protection uses current version.
Rekey may change public key and compatibility with relying parties. Archive is an old version of the same key, not another aggregate.
Evidence: `citius-core/service/key_migrate.go:99`; `citius-core/service/crypto_orchestrator_impl.go:245`; `citius-core/service/crypto_orchestrator_impl.go:696`.

## Before planning a feature

1. State the caller contract, owning context and operation in this vocabulary; separate algorithm intent, governance, custody and authorization.
2. State root versus version changes and which historical artifacts must remain usable. Name exact scope and material-preservation requirements.
3. Trace request/spec → policy/template/provider ports → side effect → repository → metadata mapping, with source evidence at each boundary.
4. Specify absent/empty/unknown/false defaults, exact domain code, capability failure and no-side-effect rejection cases.
5. Check consumed generated proto fields against their source and consumer; a local replace can supply a newer contract than source docs.
6. Record which invariants are tests, adapter obligations or review-only; plan negative controls, cloning/presence and provider interop tests.
7. For provider-held keys, treat identity binding, applied constraints, destruction, compensation and audit as explicit missing work, not implicit guarantees.

