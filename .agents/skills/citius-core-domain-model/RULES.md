# citius-core domain-model rules
Use these terms and invariants in feature plans. Evidence and current gaps are in `.agents/skills/citius-core-domain-model/SKILL.md` and `.agents/skills/citius-core-conventions/references/findings.md`.

| ID | Rule | Enforced |
|---|---|---|
| CORE-D1 | Primitive is a cryptographic family; Scope is caller input shape, not algorithm, provider or permission. Use named enums, never cross-enum numeric casts. | review/tests |
| CORE-D2 | ScopeSpecification is scope plus algorithm/property requirements; it is not provider configuration or credential input. | review/tests |
| CORE-D3 | Keep algorithm security, provider implementation, governance and provenance separate; FipsApproved does not imply a certified provider. | test/review |
| CORE-D4 | Key is the aggregate root; Version owns material, template, provider, full scope and provenance. Never create a version independently of a key. | repository contract/review |
| CORE-D5 | Policy is governance, not RBAC. Name and PublicID differ; Enforcer lookup is by name, even when a caller field says PolicyID. | review |
| CORE-D6 | Backend.Name is instance identity stored on a version; Backend.Type is the family, not the separate ProviderType classification or Instance record PublicID. | test/review |
| R2.7 | Named-policy missing/empty allowlists deny; bypass must be explicit. Nil bypass and empty restricted candidate sets are not interchangeable. | test |
| CORE-4 | Placement requirements merge policy/request by OR/max; pins never fall back; request constraints apply at creation, lasting constraints live in policy. | test |
| CORE-2 | Transform preserves exact scope/current provider; retain requires explicit compatible typed material shape and complete stored response bytes. | test |
| CORE-3 | Migrate changes provider custody, not template/scope; historical versions keep original bindings. Only switch and rekey/archive execute now. | test |
| CORE-5 | Prehashed versions record ordered accepted hashes; digest operations check selected version's hash and catalog operation, not the current key's unrelated version. | test |
| CORE-6 | Preserve nil versus stated false algorithm properties and clone shared catalog/implementation response snapshots. | test/review |
| R5.1 | Provider-owned bytes stay opaque; metadata/public-key access is not material-export authority or evidence of encrypted storage. | review |
| R5.2 | Stored-payload and plaintext transfer require an extractable version (`KeyVersion.extractable`); kept material never regains extractability or approved lineage. | test |
| CORE-11 | Transfer eligibility intersects emit/accept and recorded encoding; missing advertisement closes transfer; certified FIPS 3/4/unknown levels close plaintext channels. | test |
| CORE-D7 | Origin, approved lineage and extractability are distinct. Do not infer provider-attested per-key attributes from an instance advertisement or a GENERATED origin. | review |
| CORE-D8 | Lifecycle state on a proto is not an enforced guard. Trace root/version checks before promising protection, historical use, deletion or shredding semantics. | review |
| CORE-D9 | Mark accepted-but-unenforced fields, stub checks, unconsumed proto additions, nonatomic versions and absent compensation/audit explicitly in plans. | review |
| R1.4 | Coordinate policy/key/provider/template/crypto in service; do not merge contexts through sibling imports. | lint (depguard, `citius-core/.golangci.yml`)/review |
| R1.9 | New remote contracts use explicit safe data and narrow roles; current closure-bearing/unpaginated/material-bearing ports are not a completed remoting design. | review |
| R4.4 | Plan positive and negative invariant controls with exact codes and no-side-effect checks, not only fake success paths. | review/tests |