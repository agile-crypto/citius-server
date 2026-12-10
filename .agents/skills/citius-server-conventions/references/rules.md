# Full rule catalogue

IDs `R*` reuse `citius-plans/GOLDEN_RULES.md`. `SRV-*` are additional
server-specific rules. Evidence paths are relative to the Citius workspace root.
The checked-in revision is `7df13bd`; the snapshot also includes uncommitted
working-tree guardrails. `lint`/`hook` describe that local configuration, not
proof that a published remote pipeline contains it. See `checks.md`.

`review` means a reviewer must inspect it. `test` names existing behavior tests,
not exhaustive proof. Core checks run in the core repository, not this server's
lint invocation. The full Boundary implementation is not a prerequisite that
current code has already satisfied; see `architecture.md` and `findings.md`.

## Layering

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R1.1 | Consumers import lower layers; core must not import server, Vault, native crypto or Zitadel adapters. | `citius-plans/GOLDEN_RULES.md:16`; `citius-server/docs/design-2026/CODE_SHARING_MODULE_TOPOLOGY.md:122`; `citius-server/go.mod:9` | review here; core depguard separately |
| R1.2 | Keep the core root/error packages as vocabulary leaves; do not reintroduce server-local copies of core. | `citius-plans/GOLDEN_RULES.md:17`; `citius-server/.golangci.yml:37`; `citius-server/go.mod:9` | review here; core lint separately |
| R1.3 | Domain sibling contexts do not orchestrate each other; cross-context startup checks belong in server `internal/app`. | `citius-plans/GOLDEN_RULES.md:18`; `citius-server/internal/app/validate.go:30` | review here; core sibling fences separately |
| R1.4 | Use-case orchestration belongs in core `service/`, not handlers or server-local domain packages. | `citius-plans/GOLDEN_RULES.md:19`; `citius-server/internal/cmd/server/wire.go:232`; `citius-server/internal/cmd/server/wire.go:251` | review |
| R1.5 | Handlers store per-request factories/narrow ports, never repositories, storage or concrete providers. Do not cache request factory results. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:28`; `citius-server/.golangci.yml:37` | depguard imports; lifetime review |
| R1.6 | Use core proto/domain conversions; do not add server-owned domain conversion rules. Transport response assembly is not domain policy. Existing scope-oneof helpers are a recorded deviation. | `citius-plans/GOLDEN_RULES.md:21`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:229`; `citius-server/internal/grpc/crypto/crypto_handler.go:298` | review |
| R1.7 | Implement `provider.Backend` and optional primitive capability ports; unavailable capabilities fail as `CodeNotImplemented`, not silent fallback. | `citius-plans/GOLDEN_RULES.md:22`; `citius-core/provider/backend.go:58`; `citius-server/internal/provider/software/provider.go:136` | compile/tests partial; review |
| R1.8 | Use the narrowest read/write repository capability needed by the use case. | `citius-core/key/repository.go:14`; `citius-core/key/repository.go:36`; `citius-server/vault-storage/key/vault_repository.go:34` | compile; review |
| R1.9 | New remote ports use serializable explicit parameters, safe zero values, context first, error last and bounded lists; no functional options across transport. | `citius-plans/GOLDEN_RULES.md:24`; `citius-server/docs/design-2026/DOMAIN_PORT_INTERFACE_REVISION.md:30` | review; current ports only partially comply |
| R1.10 | Version authoritative proto sources, not server `gen/` or `graphify-out/` artifacts; regenerate instead of hand-editing bindings. | `citius-plans/GOLDEN_RULES.md:25`; `citius-server/.gitignore:31`; `citius-server/Makefile:201` | ignored `gen/`; staging review |
| SRV-7 | Public `embed` exposes stable owned values and generated service interfaces, not types named in `internal` packages or an invented gRPC channel. | `citius-server/embed/embed.go:25`; `citius-server/embed/embed.go:60`; `citius-server/embed/embed.go:85` | compile; embed tests outside default Make scope; review |

## Errors

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R2.1 | Return core domain errors or nil at service/handler boundaries; no `fmt.Errorf` in server library code. Transport helpers may return sentinels that handlers translate. | `citius-plans/GOLDEN_RULES.md:31`; `citius-server/.golangci.yml:77`; `citius-server/internal/grpc/paging/paging.go:21` | forbidigo with test/main/interactive-login exclusions |
| R2.2 | Declare `const op errors.Op`; create with core `New(ctx, op, code, message)` and wrap using `Wrap` and optional `WithMessage`. | `citius-core/errors/errors.go:19`; `citius-core/errors/errors.go:30`; `citius-core/errors/errors.go:39`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:49` | review |
| R2.3 | Inspect domain errors through code predicates or `errors.As`, never error text or a duplicated numeric taxonomy. | `citius-plans/GOLDEN_RULES.md:33`; `citius-core/errors/codes.go:28`; `citius-server/internal/grpc/status/status.go:41` | errorlint partial; review |
| R2.4 | Keep one domain-to-gRPC mapping through core `GRPCCode` and `internal/grpc/status.ToStatusError`; no status constructors elsewhere in library code. | `citius-server/internal/grpc/status/status.go:41`; `citius-server/.golangci.yml:83`; `citius-server/.golangci.yml:124` | forbidigo; status tests |
| R2.5 | Expose only the outermost domain message; do not join inner causes or disclose operation names. An empty outer message is intentional. | `citius-server/docs/design-2026/RETAIN_FOLLOWUPS_PLAN.md:16`; `citius-server/internal/grpc/status/status_test.go:106` | test; review |
| R2.6 | Log unexpected non-domain errors server-side and send `Internal` with exactly `internal error`. | `citius-server/internal/grpc/status/status.go:49`; `citius-server/internal/grpc/status/status.go:54`; `citius-server/internal/grpc/status/status_test.go:91` | test; review redaction |
| R2.7 | Fail closed on missing provider output/properties or unknown policy rules; never treat unspecified capability as satisfying a requirement. | `citius-plans/GOLDEN_RULES.md:37`; `citius-core/service/provider_output.go:19`; `citius-server/internal/provider/contract_test.go:235` | core/contract tests partial; review |
| R2.8 | Do not panic, exit or use fatal/panic logging in libraries. Use error returns even for tagged stubs that may ship. | `citius-server/.golangci.yml:79`; `citius-server/.golangci.yml:81`; `citius-server/.golangci.yml:86`; `citius-server/internal/app/vault/vault_wiring.go:92` | forbidigo/revive; default tags miss Vault stub |

## Contracts

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| SRV-1 | Author northbound contracts in `api/proto`, southbound provider protos in `proto/server/provider`, canonical store protos in core. Compare generated dependency versions; server copies are not authority. | `citius-server/go.mod:8`; `api/proto/services/key_management_service.proto:7`; `citius-server/proto/server/provider/key_management.proto:4`; `citius-core/proto/store/key.proto:4` | review; Buf lint only |
| SRV-6 | Preserve the full operation metadata needed for later decrypt/verify: key version, typed provider output and digest hash. Clone user-context maps; invalid signatures return `Valid=false`, not a successful-valid result or generic failure. | `api/proto/messages/metadata.proto:315`; `api/proto/messages/metadata.proto:354`; `citius-server/internal/grpc/crypto/crypto_handler.go:72`; `citius-server/internal/grpc/crypto/crypto_handler.go:148`; `citius-server/internal/grpc/crypto/crypto_handler.go:225` | tests partial; review |
| SRV-9 | Preserve proto field numbers/oneof semantics; reserve removed fields, keep one generated Go identity, and review compatibility against the source and pinned bindings. Do not infer a breaking gate from Buf configuration alone. | `api/proto/messages/key_management.proto:100`; `api/proto/messages/key_management.proto:168`; `citius-server/proto/buf.yaml:7`; `citius-server/Makefile:181` | Buf lint; compatibility review; no server Buf breaking invocation |

## Validation

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R3.1 | Named-resource handler order is authorization, unsupported-input rejection, core conversion, then use-case invocation. Avoid request-scoped construction before cheap validation; list filtering has a documented collection-read exception. | `citius-plans/GOLDEN_RULES.md:44`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:229`; `citius-server/internal/grpc/keymanagement/list_keys.go:40` | review; existing deviations |
| R3.2 | Reject fields or intents that nothing implements; never silently drop provider settings, lifecycle scheduling, unsupported filters or policy formats. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:117`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:267`; `citius-server/internal/grpc/policy/crypto_policy_handler.go:152` | handler/smoke tests; review |
| R3.3 | Core orchestrators revalidate and own policy, lifecycle, scope and provider-capability decisions; handlers must not duplicate them. | `citius-plans/GOLDEN_RULES.md:46`; `citius-server/internal/grpc/crypto/crypto_handler.go:37`; `citius-server/internal/app/validate.go:30` | core/provider-coupled tests; review |
| R3.4 | Constructors reject nil dependencies with `CodeInvalidArgument`; authorization checks are required even in disabled mode, represented by explicit allow closures. | `citius-server/internal/grpc/keymanagement/register.go:33`; `citius-server/internal/cmd/server/deployment.go:60`; `citius-server/internal/cmd/server/deployment.go:129` | constructor/deployment tests; review |
| R3.5 | Validate provider/template consistency once at startup and reject advertised algorithms with missing required primitive capabilities. | `citius-server/internal/app/validate.go:30`; `citius-server/internal/app/validate.go:85`; `citius-server/internal/cmd/server/wire.go:168` | tests; review; non-advertising providers are skipped |
| SRV-5 | Call provider protobuf validation before dispatch and reuse a compiled validator across requests; proto annotations alone do not execute validation. | `citius-server/internal/provider/software/reqvalidate.go:19`; `citius-server/internal/provider/software/reqvalidate.go:43`; `citius-server/internal/provider/software/provider.go:70` | provider negative tests; review |
| SRV-8 | Explicitly lint/test each shipping build tag, especially `vault_plugin`; a green default configuration does not cover excluded code. | `citius-server/internal/app/vault/vault_wiring.go:1`; `citius-server/internal/app/vault/vault_wiring.go:92`; `citius-server/Makefile:147` | extra tagged lint; review, not default CI |

## Tests

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R4.1 | Keep testify in tests only; use table-driven subtests for behavior variants. | `citius-plans/GOLDEN_RULES.md:54`; `citius-server/.golangci.yml:63`; `citius-server/internal/provider/openssl/sign_digest_test.go:92` | depguard imports; style review |
| R4.2 | Negative handler tests assert exact gRPC status codes; do not accept any non-nil error as proof of the intended refusal. | `citius-plans/GOLDEN_RULES.md:55`; `citius-server/internal/grpc/status/status_test.go:19` | review; existing exact-code tests |
| R4.3 | Use real server wiring/providers for smoke and cover every backend's successful provider-output contract. Direct handler smoke does not substitute for authenticated network E2E. | `citius-server/internal/cmd/server/testable.go:45`; `citius-server/internal/provider/contract_test.go:27`; `citius-server/test/integration/auth/README.md:21` | unit/contract/smoke; OpenSSL omitted from shared contract table |
| R4.4 | Give every new mechanical check a failing negative control, then restore the original bytes. | `citius-plans/GOLDEN_RULES.md:57`; `citius-server/test/smoke/provider/smoke_test.go:90` | review |
| R4.5 | Never weaken tests to go green or edit conformance cases. Changed expectations require traced and verified behavior, explained to reviewers. | `citius-plans/GOLDEN_RULES.md:58`; `citius-server/scripts/golden_rules_diff.py:91`; `citius-server/scripts/golden_rules_diff.py:99` | local hook/diff warnings, not automatic assertion-weakening rejection |
| R4.6 | Crypto changes require independent vectors or cross-provider verification, including negative tamper/parameter cases; self round-trips alone are insufficient. | `citius-plans/GOLDEN_RULES.md:59`; `citius-server/internal/provider/openssl/sign_digest_test.go:92`; `citius-server/internal/provider/openssl/sign_digest_test.go:214` | interop tests; coverage review |
| R4.7 | Test requested scenarios, contracts and invariants, not trivial getters or the behavior of mocks alone. | `citius-plans/GOLDEN_RULES.md:60`; `citius-server/internal/provider/contract_test.go:27` | review |

## Security

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R5.1 | Private key material remains opaque provider payload in core; northbound key metadata must not expose it. Clone shared catalogue messages before responses. | `citius-plans/GOLDEN_RULES.md:66`; `citius-server/internal/provider/software/encoding.go:65`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:49`; `citius-server/internal/grpc/discovery/list_templates.go:94` | ownership tests partial; review |
| R5.2 | Preserve non-extractable provenance once set and require permitted channels for plaintext transfer. Do not equate entity defaults with generated software-key provenance; pinned core records software keys extractable. | `citius-plans/GOLDEN_RULES.md:67`; `citius-server/test/smoke/crypto/key_transfer_smoke_test.go:84`; `citius-server/test/smoke/crypto/key_transfer_smoke_test.go:94` | core/transfer tests; version-aware review |
| R5.3 | Enforce cryptographic policy in core use cases on every applicable operation, not in handler or provider-specific shortcuts. | `citius-plans/GOLDEN_RULES.md:68`; `citius-server/internal/grpc/crypto/crypto_handler.go:37` | provider-coupled/core tests; review |
| R5.4 | Compose network method permissions with injected resource checks; enabled auth denies missing claims/empty allow lists and deny patterns override allow. | `citius-server/internal/auth/policies.go:56`; `citius-server/internal/auth/resource.go:21`; `citius-server/internal/grpc/authz/authz.go:39`; `citius-server/internal/auth/resource_test.go:77` | auth/registry tests; live E2E opt-in |
| R5.5 | Do not log key bytes, PINs, bearer tokens or credentials; use protected external secret sources, never inline committed values. Env credentials are current runtime inputs, not evidence of a universal reference-only API. | `citius-plans/GOLDEN_RULES.md:70`; `citius-server/docs/GO_CODING_GUIDELINES.md:668`; `citius-server/internal/auth/config.go:16` | review; no generic field-classification/redaction framework |
| SRV-2 | Do not claim storage encryption, integrity or durability from Vault SDK imports, wrapping-field comments or in-memory protobuf round-trips. Require an actual wrapper/persistent-store path. | `citius-server/README.md:42`; `citius-server/README.md:151`; `citius-server/internal/cmd/server/wire.go:72`; `citius-server/vault-storage/key/vault_repository.go:169` | review; current path lacks application wrapping |
| SRV-3 | Coordinate compound writes across request factories and test conflicts/partial failures; do not claim transaction, rollback or CAS guarantees from separate storage operations. | `citius-server/vault-storage/key/vault_repository.go:338`; `citius-server/vault-storage/key/vault_options.go:37`; `citius-server/internal/cmd/server/wire.go:232`; `citius-server/internal/grpc/policy/crypto_policy_handler.go:109` | review; temporary concurrency probe demonstrated the gap |
| SRV-4 | Report FIPS activation separately from validated-module certification; advertise only evidenced security properties. | `citius-server/README.md:92`; `citius-server/internal/provider/openssl/capability.go:194`; `citius-server/internal/provider/openssl/capability.go:199` | review; current certification claim is a deviation |
| SRV-10 | Require TLS with enabled bearer auth, leave insecure introspection/reflection off for production, and explicitly verify auth mode and expected audience. Direct embed calls do not install network interceptors. | `citius-server/internal/cmd/server/main/main.go:42`; `citius-server/internal/cmd/server/main/main.go:79`; `citius-server/internal/auth/config.go:52`; `citius-server/internal/auth/config.go:95`; `citius-server/embed/embed.go:60` | runtime TLS guard; config/auth tests; deployment review |

## Style

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R6.2 | Pass request context first; constructors return errors; functional options configure local objects, not remote port semantics. Forward request context through factory construction as well as operations. | `citius-plans/GOLDEN_RULES.md:77`; `citius-server/internal/grpc/keymanagement/register.go:33`; `citius-server/vault-storage/key/vault_options.go:9`; `citius-server/internal/cmd/server/wire.go:93` | review; captured-context deviation |
| R6.3 | Assert generated service/port implementations at compile time and document nontrivial proto mappings. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:35`; `citius-server/vault-storage/key/vault_repository.go:34` | compiler checks interface shape; presence/mapping review |
| R6.4 | Use structured `log/slog` fields and no `fmt.Print*` in library code; core must not log. | `citius-server/internal/grpc/status/status.go:49`; `citius-server/.golangci.yml:75`; `citius-server/internal/cmd/server/wire.go:214` | printing lint; structured-logging review; current `log.Printf` exception is not enforced away |
| R6.5 | Use lowercase aliases, snake_case Go filenames and documented exports; keep complexity below configured thresholds unless narrowly justified. | `citius-server/.golangci.yml:24`; `citius-server/.golangci.yml:89`; `citius-server/.golangci.yml:97` | revive, cyclop, gocognit with exclusions |

## Commits

| ID | Rule | Evidence (path:line) | Enforced |
|---|---|---|---|
| R6.1 | Comments explain reasons/behavior, not plan, ticket or finding identifiers, implementation phases or next-commit instructions. | `citius-plans/GOLDEN_RULES.md:76`; `citius-server/scripts/golden_rules_diff.py:23`; `citius-server/scripts/golden_rules_diff.py:75` | added non-test Go comments: local diff/hook; existing prose and uncommitted changes: review |
| R6.6 | One scoped task per commit; CI green first; stage explicit paths; do not bypass hooks, amend or push unless asked. | `citius-plans/GOLDEN_RULES.md:81`; `citius-server/Makefile:83`; `citius-server/.githooks/pre-push:14` | pre-push gate when installed; staging/push policy review |

## Interpreting apparent contradictions

- R1.5 forbids concrete backends and repositories, not the **core provider
  catalogue port** or its generated `ProviderInfo` type. These are deliberately
  allowed by `grpc-handlers-thin` (`citius-server/.golangci.yml:37`).
- R1.6/R3.1 remain review rules; existing server-oneof conversion helpers and
  pre-conversion factory construction are findings, not newly approved patterns.
- R5.2's bare version default does not imply that software-generated keys are
  non-extractable: the pinned implementation infers generation provenance from
  transfer capabilities. New `KeyExportability` source fields are not deployed
  by this server pin (`citius-server/go.mod:8`, `api/proto/messages/key_management.proto:194`).
- The Golden Rules' general enforcement account is stronger than this repository
  snapshot: some new hooks/checks are untracked or modified locally. Their
  availability and negative controls were not validated in remote CI.
- The no-bypass rule takes precedence over bypass suggestions in hook comments
  (`citius-server/.githooks/pre-push:17`). Report failing checks; do not disable them.