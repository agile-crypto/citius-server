# Full rule catalogue

IDs `R*` reuse `citius-plans/GOLDEN_RULES.md`. `SRV-*` are additional
server-specific rules. Evidence paths are `repo/path` on the default branch.
`lint` names `.golangci.yml` as run by `make ci`; `hook` is the tracked
pre-push hook. See `checks.md`.

`review` means a reviewer must inspect it. `test` names existing behavior tests,
not exhaustive proof. Core checks run in the core repository, not this server's
lint invocation. The full Boundary implementation is not a prerequisite that
current code has already satisfied; see `architecture.md` and `findings.md`.

## Layering

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R1.1 | Consumers import lower layers; core must not import server, Vault, native crypto or Zitadel adapters. | `citius-plans/GOLDEN_RULES.md` (§ 1. Layering (DDD)); `citius-plans/DESIGN_GOALS.md` (§ How the repos fit together); `citius-server/go.mod` | review (no adapter-import lint in core or server) |
| R1.2 | Keep the core root/error packages as vocabulary leaves; do not reintroduce server-local copies of core. | `citius-plans/GOLDEN_RULES.md`; `citius-core/.golangci.yml`; `citius-server/go.mod` | core lint (`core-is-leaf`, `errors-is-leaf`); review here |
| R1.3 | Domain sibling contexts do not orchestrate each other; cross-context startup checks belong in server `internal/app`. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/app/validate.go` (`ValidateProviderCapabilities`) | core lint (`*-no-siblings`); review here |
| R1.4 | Use-case orchestration belongs in core `service/`, not handlers or server-local domain packages. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/cmd/server/wire.go` (`buildVaultKeyOrchestrator`, `buildVaultCryptoOrchestrator`) | review |
| R1.5 | Handlers store per-request factories/narrow ports, never repositories, storage or concrete providers. Do not cache request factory results. | `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler`); `citius-server/.golangci.yml` | review (no handler-import depguard on main) |
| R1.6 | Use core proto/domain conversions; do not add server-owned domain conversion rules. Transport response assembly is not domain policy. Existing scope-oneof helpers are a recorded deviation. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.MigrateKey`); `citius-server/internal/grpc/crypto/crypto_handler.go` (`extractSigningScopeParams`) | review |
| R1.7 | Implement `provider.Backend` and optional primitive capability ports; unavailable capabilities fail as `CodeNotImplemented`, not silent fallback. | `citius-plans/GOLDEN_RULES.md`; `citius-core/provider/backend.go` (`Backend`); `citius-server/internal/provider/software/provider.go` (`Provider.Sign`) | compile/tests partial; review |
| R1.8 | Use the narrowest read/write repository capability needed by the use case. | `citius-core/key/repository.go` (`ReadOnlyRepository`); `citius-server/vault-storage/key/vault_repository.go` | compile; review |
| R1.9 | New remote ports use serializable explicit parameters, safe zero values, context first, error last and bounded lists; no functional options across transport. | `citius-plans/GOLDEN_RULES.md` (§ 1. Layering (DDD)) | review; current ports only partially comply |
| R1.10 | Version authoritative proto sources, not server `gen/` or `graphify-out/` artifacts; regenerate instead of hand-editing bindings. | `citius-plans/GOLDEN_RULES.md`; `citius-server/.gitignore`; `citius-server/Makefile` (target `proto`) | ignored `gen/`; staging review |
| SRV-7 | Public `embed` exposes stable owned values and generated service interfaces, not types named in `internal` packages or an invented gRPC channel. | `citius-server/embed/embed.go` (`Config`, `New`, `Core.KeyManagementHandler`) | compile; embed tests outside default Make scope; review |

## Errors

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R2.1 | Return core domain errors or nil at service/handler boundaries; no `fmt.Errorf` in server library code. Transport helpers may return sentinels that handlers translate. | `citius-plans/GOLDEN_RULES.md`; `citius-server/.golangci.yml` (`linters.settings.forbidigo.forbid`); `citius-server/internal/grpc/paging/paging.go` (`Window`) | forbidigo with test/main/interactive-login exclusions |
| R2.2 | Declare `const op errors.Op`; create with core `New(ctx, op, code, message)` and wrap using `Wrap` and optional `WithMessage`. | `citius-core/errors/errors.go` (`Op`, `New`, `Wrap`); `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.CreateKey`) | review |
| R2.3 | Inspect domain errors through code predicates or `errors.As`, never error text or a duplicated numeric taxonomy. | `citius-plans/GOLDEN_RULES.md`; `citius-core/errors/codes.go` (`GRPCCode`); `citius-server/internal/grpc/status/status.go` (`ToStatusError`) | errorlint partial; review |
| R2.4 | Keep one domain-to-gRPC mapping through core `GRPCCode` and `internal/grpc/status.ToStatusError`; no status constructors elsewhere in library code. | `citius-server/internal/grpc/status/status.go` (`ToStatusError`); `citius-core/errors/codes.go` (`GRPCCode`) | status tests; review (no status-constructor lint on main) |
| R2.5 | Expose only the outermost domain message; do not join inner causes or disclose operation names. An empty outer message is intentional. | `citius-plans/GOLDEN_RULES.md` (§ 2. Errors); `citius-server/internal/grpc/status/status_test.go` (`TestToStatusError_WrappedDomainError_ExposesOnlyOuterMessage`) | test; review |
| R2.6 | Log unexpected non-domain errors server-side and send `Internal` with exactly `internal error`. | `citius-server/internal/grpc/status/status.go` (`ToStatusError`, `internalErrorMessage`); `citius-server/internal/grpc/status/status_test.go` (`TestToStatusError_UnknownError_ReturnsInternal`) | test; review redaction |
| R2.7 | Fail closed on missing provider output/properties or unknown policy rules; never treat unspecified capability as satisfying a requirement. | `citius-plans/GOLDEN_RULES.md`; `citius-core/service/key/provider_output.go` (`requireProviderOutput`); `citius-server/internal/provider/contract_test.go` (`requireAlgorithmOutput`) | core/contract tests partial; review |
| R2.8 | Do not panic, exit or use fatal/panic logging in libraries. Use error returns even for tagged stubs that may ship. | `citius-server/.golangci.yml` (`linters.settings.forbidigo.forbid`, `linters.exclusions.rules`); `citius-server/internal/app/vault/vault_wiring.go` (`VaultProviders.Bind`) | forbidigo (`os.Exit`, `log.Fatal`/`log.Panic`; not `panic`); review; default tags miss Vault stub |

## Contracts

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| SRV-1 | Author northbound contracts in `api/proto`, southbound provider protos in `proto/server/provider`, canonical store protos in core. Compare generated dependency versions; server copies are not authority. | `citius-server/go.mod`; `api/proto/services/key_management_service.proto`; `citius-server/proto/server/provider/key_management.proto`; `citius-core/proto/store/key.proto` | review; Buf lint only |
| SRV-6 | Preserve the full operation metadata needed for later decrypt/verify: key version, typed provider output and digest hash. Clone user-context maps; invalid signatures return `Valid=false`, not a successful-valid result or generic failure. | `api/proto/messages/metadata.proto` (`OperationMetadata.key_version`, `OperationMetadata.digest_hash`); `citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Decrypt`, `CryptoHandler.Verify`, `CryptoHandler.DigestVerify`) | tests partial; review |
| SRV-9 | Preserve proto field numbers/oneof semantics; reserve removed fields, keep one generated Go identity, and review compatibility against the source and pinned bindings. Do not infer a breaking gate from Buf configuration alone. | `api/proto/messages/key_management.proto` (`CreateKeyRequest`, `KeyMetadata`); `citius-server/proto/buf.yaml` (`breaking.use`); `citius-server/Makefile` (target `lint-proto`) | Buf lint; compatibility review; no server Buf breaking invocation |

## Validation

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R3.1 | Named-resource handler order is authorization, unsupported-input rejection, core conversion, then use-case invocation. Avoid request-scoped construction before cheap validation; list filtering has a documented collection-read exception. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.MigrateKey`); `citius-server/internal/grpc/keymanagement/list_keys.go` (`KeyManagementHandler.ListKeys`) | review; existing deviations |
| R3.2 | Reject fields or intents that nothing implements; never silently drop provider settings, lifecycle scheduling, unsupported filters or policy formats. | `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`rejectUnconsumedCreateFields`, `KeyManagementHandler.ValidateKeyOperation`); `citius-server/internal/grpc/policy/crypto_policy_handler.go` (`checkFormat`) | handler/smoke tests; review |
| R3.3 | Core orchestrators revalidate and own policy, lifecycle, scope and provider-capability decisions; handlers must not duplicate them. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Encrypt`); `citius-server/internal/app/validate.go` (`ValidateProviderCapabilities`) | core/provider-coupled tests; review |
| R3.4 | Constructors reject nil dependencies with `CodeInvalidArgument`; authorization checks are required even in disabled mode, represented by explicit allow closures. | `citius-server/internal/grpc/keymanagement/register.go` (`New`); `citius-server/internal/cmd/server/deployment.go` (`FactorySet`, `Services.Validate`) | constructor/deployment tests; review |
| R3.5 | Validate provider/template consistency once at startup and reject advertised algorithms with missing required primitive capabilities. | `citius-server/internal/app/validate.go` (`ValidateProviderCapabilities`, `ValidateAllProviders`); `citius-server/internal/cmd/server/wire.go` (`buildProviderRegistry`) | tests; review; non-advertising providers are skipped |
| SRV-5 | Call provider protobuf validation before dispatch and reuse a compiled validator across requests; proto annotations alone do not execute validation. | `citius-server/internal/provider/software/reqvalidate.go` (`requestValidatorOnce`, `validateRequest`); `citius-server/internal/provider/software/provider.go` (`Provider.GenerateKey`) | provider negative tests; review |
| SRV-8 | Explicitly lint/test each shipping build tag, especially `vault_plugin`; a green default configuration does not cover excluded code. | `citius-server/internal/app/vault/vault_wiring.go` (`VaultProviders.Bind`); `citius-server/Makefile` (target `test-race`) | extra tagged lint; review, not default CI |

## Tests

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R4.1 | Keep testify in tests only; use table-driven subtests for behavior variants. | `citius-plans/GOLDEN_RULES.md`; `citius-server/.golangci.yml` (`linters.settings.depguard.rules`); `citius-server/internal/provider/openssl/sign_digest_test.go` (`TestSignDigest_ECDSA_verifiesWithSoftware`) | depguard imports; style review |
| R4.2 | Negative handler tests assert exact gRPC status codes; do not accept any non-nil error as proof of the intended refusal. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/status/status_test.go` (`TestToStatusError_KeyNotFound`) | review; existing exact-code tests |
| R4.3 | Use real server wiring/providers for smoke and cover every backend's successful provider-output contract. Direct handler smoke does not substitute for authenticated network E2E. | `citius-server/internal/cmd/server/testable.go` (`NewTestableServer`); `citius-server/internal/provider/contract_test.go` (`TestBackends_alwaysSetProviderOutput`); `citius-server/test/integration/auth/README.md` (§ Prerequisites) | unit/contract/smoke; OpenSSL omitted from shared contract table |
| R4.4 | Give every new mechanical check a failing negative control, then restore the original bytes. | `citius-plans/GOLDEN_RULES.md`; `citius-server/test/smoke/provider/smoke_test.go` (`TestGenerateKeyRequest_validate_nilAlgorithm`) | review |
| R4.5 | Never weaken tests to go green or edit conformance cases. Changed expectations require traced and verified behavior, explained to reviewers. | `citius-plans/GOLDEN_RULES.md` (§ 4. Tests) | review (no assertion-weakening check on main) |
| R4.6 | Crypto changes require independent vectors or cross-provider verification, including negative tamper/parameter cases; self round-trips alone are insufficient. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/provider/openssl/sign_digest_test.go` (`TestSignDigest_ECDSA_verifiesWithSoftware`, `TestSignDigest_RSA_verifiesWithSoftware`) | interop tests; coverage review |
| R4.7 | Test requested scenarios, contracts and invariants, not trivial getters or the behavior of mocks alone. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/provider/contract_test.go` (`TestBackends_alwaysSetProviderOutput`) | review |

## Security

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R5.1 | Private key material remains opaque provider payload in core; northbound key metadata must not expose it. Clone shared catalogue messages before responses. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/provider/software/encoding.go` (`generatedKey`); `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.CreateKey`); `citius-server/internal/grpc/discovery/list_templates.go` (`templateInfo`) | ownership tests partial; review |
| R5.2 | Preserve non-extractable provenance once set and require permitted channels for plaintext transfer. Do not equate entity defaults with generated software-key provenance; pinned core records software keys extractable. | `citius-plans/GOLDEN_RULES.md`; `citius-server/test/smoke/crypto/key_transfer_smoke_test.go` (`TestSmoke_MigrateKey_ProviderSwitch_keepsExtractability`) | core/transfer tests; version-aware review |
| R5.3 | Enforce cryptographic policy in core use cases on every applicable operation, not in handler or provider-specific shortcuts. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Encrypt`) | provider-coupled/core tests; review |
| R5.4 | Compose network method permissions with injected resource checks; enabled auth denies missing claims/empty allow lists and deny patterns override allow. | `citius-server/internal/auth/policies.go` (`policyRegistry`); `citius-server/internal/auth/resource.go` (`AuthorizeKey`); `citius-server/internal/grpc/authz/authz.go` (`translate`); `citius-server/internal/auth/resource_test.go` (`TestAuthorize_NoClaimsButEnabled_Denies`) | auth/registry tests; live E2E opt-in |
| R5.5 | Do not log key bytes, PINs, bearer tokens or credentials; use protected external secret sources, never inline committed values. Env credentials are current runtime inputs, not evidence of a universal reference-only API. | `citius-plans/GOLDEN_RULES.md` (§ 5. Security); `citius-server/internal/auth/config.go` (`LoadFromEnv`) | review; no generic field-classification/redaction framework |
| SRV-2 | Do not claim storage encryption, integrity or durability from Vault SDK imports, wrapping-field comments or in-memory protobuf round-trips. Require an actual wrapper/persistent-store path. | `citius-server/README.md` (§ What works today; § Roadmap); `citius-server/internal/cmd/server/wire.go` (`WireFactorySet`); `citius-server/vault-storage/key/vault_repository.go` (`put`) | review; current path lacks application wrapping |
| SRV-3 | Coordinate compound writes across request factories and test conflicts/partial failures; do not claim transaction, rollback or CAS guarantees from separate storage operations. | `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.CreateKey`); `citius-server/vault-storage/key/vault_options.go` (`WithLock`); `citius-server/internal/cmd/server/wire.go` (`buildVaultKeyOrchestrator`); `citius-server/internal/grpc/policy/crypto_policy_handler.go` | review; temporary concurrency probe demonstrated the gap |
| SRV-4 | Report FIPS activation separately from validated-module certification; advertise only evidenced security properties. | `citius-server/README.md` (§ Container image); `citius-server/internal/provider/openssl/capability.go` (`fips140Certification`) | review; current certification claim is a deviation |
| SRV-10 | Require TLS with enabled bearer auth, leave insecure introspection/reflection off for production, and explicitly verify auth mode and expected audience. Direct embed calls do not install network interceptors. | `citius-server/internal/cmd/server/main/main.go` (`main`); `citius-server/internal/auth/config.go` (`Config.IntrospectSecret`, `LoadFromEnv`); `citius-server/embed/embed.go` (`New`) | runtime TLS guard; config/auth tests; deployment review |

## Style

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R6.2 | Pass request context first; constructors return errors; functional options configure local objects, not remote port semantics. Forward request context through factory construction as well as operations. | `citius-plans/GOLDEN_RULES.md`; `citius-server/internal/grpc/keymanagement/register.go` (`New`); `citius-server/vault-storage/key/vault_options.go` (`VaultRepositoryOption`); `citius-server/internal/cmd/server/wire.go` (`wireFactoriesWithStorage`) | review; captured-context deviation |
| R6.3 | Assert generated service/port implementations at compile time and document nontrivial proto mappings. | `citius-server/internal/grpc/keymanagement/key_management_handler.go`; `citius-server/vault-storage/key/vault_repository.go` | compiler checks interface shape; presence/mapping review |
| R6.4 | Use structured `log/slog` fields and no `fmt.Print*` in library code; core must not log. | `citius-server/internal/grpc/status/status.go` (`ToStatusError`); `citius-server/.golangci.yml` (`linters.settings.forbidigo.forbid`); `citius-server/internal/cmd/server/wire.go` (`registerFIPSProvider`) | printing lint; structured-logging review; current `log.Printf` exception is not enforced away |
| R6.5 | Use lowercase aliases, snake_case Go filenames and documented exports; keep complexity below configured thresholds unless narrowly justified. | `citius-server/.golangci.yml` (`settings.cyclop.max-complexity`, `linters.exclusions.rules`, `linters.exclusions.paths`) | revive, cyclop, gocognit with exclusions |

## Commits

| ID | Rule | Evidence | Enforced |
|---|---|---|---|
| R6.1 | Comments explain reasons/behavior, not plan, ticket or finding identifiers, implementation phases or next-commit instructions. | `citius-plans/GOLDEN_RULES.md` (§ 6. Style and commits) | review (no diff check on main) |
| R6.6 | One scoped task per commit; CI green first; stage explicit paths; do not bypass hooks, amend or push unless asked. | `citius-plans/GOLDEN_RULES.md`; `citius-server/Makefile` (target `ci`); `citius-server/.githooks/pre-push` | pre-push gate when installed; staging/push policy review |

## Interpreting apparent contradictions

- R1.5 forbids concrete backends and repositories, not the **core provider
  catalogue port** or its generated `ProviderInfo` type; handlers may use both.
- R1.6/R3.1 remain review rules; existing server-oneof conversion helpers and
  pre-conversion factory construction are findings, not newly approved patterns.
- R5.2's bare version default does not imply that software-generated keys are
  non-extractable: core infers generation provenance from transfer
  capabilities (`citius-core/service/key/key_provenance.go` (`generatedProvenance`)).
- `citius-plans/GOLDEN_RULES.md` (§ 7. Mechanical checks) describes gates
  stronger than server main has (handler depguard, status/panic forbidigo,
  pre-commit diff script). Treat those as proposed here.
- The no-bypass rule takes precedence over bypass suggestions in hook comments
  (`citius-server/.githooks/pre-push`). Report failing checks; do not disable them.