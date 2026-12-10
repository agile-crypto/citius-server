# Contracts and compatibility

## Source ownership is not the same as runtime version

| Surface | Authoritative source | Server's current consumption |
|---|---|---|
| Northbound crypto API | `api/proto` | `citius-api-go v0.3.0`; do not generate a second API Go identity in server. |
| Southbound provider messages/services | `citius-server/proto/server/provider` | `citius-provider-go v0.1.0`; local generation feeds its publishing workflow. |
| Domain/ports and persistence records | `citius-core`, including `proto/store` → `store` | Published core `v0.4.2`, not automatically the sibling checkout. |
| Vault persistence adapter | Co-located `vault-storage` module | Root `replace` points to `./vault-storage`; it also pins API `v0.3.0` and core `v0.4.2`. |
| Native crypto bridge | `ossl-go` | Published `v0.1.0`; concrete OpenSSL provider owns its context. |

Evidence: `citius-server/go.mod:8`, `citius-server/go.mod:9`,
`citius-server/go.mod:10`, `citius-server/go.mod:11`,
`citius-server/go.mod:116`, `citius-server/vault-storage/go.mod:6`,
`citius-server/vault-storage/go.mod:7`,
`api/proto/services/key_management_service.proto:7`,
`citius-server/proto/server/provider/key_management.proto:4`,
`citius-core/proto/store/key.proto:4`.

The current API source reserves removed `provider_configuration` and
`extractable` fields, and adds `KeyExportability` to metadata/state. The pinned
Go bindings still expose provider configuration and `Extractable bool`.
Handlers reject the old unsupported configuration input; they have not adopted
the new exportability model just because the sibling source changed.
Evidence: `api/proto/messages/key_management.proto:100`,
`api/proto/messages/key_management.proto:168`,
`api/proto/messages/key_management.proto:194`,
`api/proto/messages/key_management.proto:790`,
`api/proto/messages/key_management.proto:799`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:117`.
The actual module-cache bindings and pinned core were inspected to confirm
this distinction; current sibling key/provenance sources are newer.

`citius-server/proto/api` is a stale import-resolution copy, not API authority.
For example, current source has `UpdateKeyState`; the local service copy lacks
it. `proto/server/store` is also a stale duplicate: production adapters import
core store records. Do not update those duplicates as a substitute for a
coordinated API/core change.
Evidence: `api/proto/services/key_management_service.proto:85`,
`citius-server/proto/api/services/key_management_service.proto:31`,
`citius-server/proto/server/store/key.proto:4`,
`citius-server/vault-storage/key/vault_repository.go:203`.

## Northbound gRPC surface

The proto package is `caas.crypto.v1`; Go messages/types/services are separate
generated packages from `citius-api-go`. Five services are registered by the
normal binary. The following **23 methods** have current handler implementations;
generated interface completeness is not implementation completeness.
Evidence: `api/proto/services/key_management_service.proto:5`,
`citius-server/internal/cmd/server/deployment.go:107`.

| Service | Implemented methods | Important limits |
|---|---|---|
| KeyManagement | `CreateKey`, `ReadKey`, `ListKeys`, `TransformKey`, `MigrateKey`, `ValidateKeyOperation` | Validation implements migrate intent only. Delete, rotate, policy update, export/import and inherited state update are unimplemented. |
| Crypto | `Encrypt`, `Decrypt`, `Sign`, `Verify`, `DigestSign`, `DigestVerify` | MAC, Digest, XOF, random and streaming are not implemented northbound. |
| CryptoPolicy | `CreateCryptoPolicy`, `ReadCryptoPolicy`, `UpdateCryptoPolicy` | JSON only; full document replacement; no atomic expected-version CAS. Delete/list/evaluate/batch-evaluate unimplemented. |
| AlgorithmDiscovery | `ListTemplates`, `GetTemplate`, `ListScopes` | Reads the configured catalogue; returned template messages are cloned. |
| Provider | `ListProviders`, `GetProvider`, `ListProviderInstances`, `GetProviderInstance`, `MatchProviders` | Compiled registry only; register/update/delete instance RPCs unimplemented. |

Evidence: `citius-server/README.md:23`, `citius-server/README.md:24`,
`citius-server/README.md:25`, `citius-server/README.md:26`,
`citius-server/README.md:27`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:156`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:267`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:308`,
`citius-server/internal/grpc/provider/provider_handler.go:31`.

`KeyEstablishmentService` and `StreamingCryptoService` have constructors and
interfaces but remain stub handlers and are excluded from `ServedServices`.
Handlers embed `Unimplemented*Server`; callers receive standard Unimplemented
errors for inherited or explicit stubs. Do not replace these with panic stubs
or silently successful no-ops.
Evidence: `citius-server/internal/cmd/server/deployment.go:107`,
`citius-server/internal/grpc/keyestablishment/key_establishment_handler.go:31`,
`citius-server/internal/grpc/streaming/streaming_crypto_handler.go:38`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:28`.

### Request semantics

| Operation | Current contract |
|---|---|
| CreateKey | Authorize key and supplied policy names. Reject provider configuration and activation/expiration timestamps. Build core creation spec, use provider requirements and convert metadata. |
| TransformKey | Current handler requires `scope_spec`, optionally accepts template ID and retain-bytes intent. It is not merely a request builder for every source-API option. |
| MigrateKey | Core `MigrateKeySpec.FromProto` then orchestrator; migration result converted in core. |
| ValidateKeyOperation | Migrate intent assesses strategies without applying migration; transform intent returns Unimplemented; missing intent returns InvalidArgument. |
| ReadKey / crypto metadata version | Zero version means current/latest; nonzero versions identify historical material where supported. Preserve returned version for later operations. |
| Policy format | Empty means JSON; `json` accepted; other formats rejected. Update replaces the document wholesale. |
| MatchProviders | Uses core rank/requirements, best eligible instance first. It does not incorporate a crypto policy's extra requirements. All served instances are enabled. |

Evidence: `citius-server/internal/grpc/keymanagement/key_management_handler.go:49`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:117`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:166`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:229`,
`citius-server/internal/grpc/keymanagement/key_management_handler.go:267`,
`citius-server/internal/grpc/policy/crypto_policy_handler.go:109`,
`citius-server/internal/grpc/policy/crypto_policy_handler.go:152`,
`citius-server/internal/grpc/provider/match.go:34`.

### Listing semantics

Transport paging uses a decimal offset token after sorting the complete
collection; clients must treat it as opaque. Negative sizes, malformed or
out-of-range tokens fail. Page size zero returns all remaining matches.
It is not a durable cursor/snapshot and does not bound underlying storage work.

`ListKeys` filters provider, policy and lifecycle state; scope filtering is
rejected. Resource PermissionDenied filters out that item, other auth failures
fail the call. Templates and providers have their own filters; provider
requirements are matched in core rather than reimplemented in the handler.
Evidence: `citius-server/internal/grpc/paging/paging.go:21`,
`citius-server/internal/grpc/keymanagement/list_keys.go:28`,
`citius-server/internal/grpc/keymanagement/list_keys.go:71`,
`citius-server/internal/grpc/discovery/list_templates.go:27`,
`citius-server/internal/grpc/provider/providers.go:31`,
`citius-server/internal/grpc/provider/instances.go:22`.

## Error contract

Core domain errors carry a Code, operation name, message and optional cause.
Use core `New`/`Wrap`; transports use the single `ToStatusError` mapper.
The core code values below are the server's pinned taxonomy, not gRPC numeric
values. The inspected workspace error files match the pinned module.

| Core Code / value | Northbound gRPC code |
|---|---|
| Internal / 0 | Internal |
| InvalidArgument / 1 | InvalidArgument |
| NotFound / 2; KeyNotFound / 3; PolicyNotFound / 4; TemplateNotFound / 5; ProviderNotFound / 6 | NotFound |
| PolicyViolation / 7 | PermissionDenied |
| AlreadyExists / 8 | AlreadyExists |
| NotImplemented / 9 | Unimplemented |
| Unauthenticated / 10 | Unauthenticated |
| Unavailable / 11 | Unavailable |
| DataLoss / 12 | DataLoss |
| FailedPrecondition / 13 | FailedPrecondition |
| Unknown/non-domain | Internal |
| nil | nil / OK |

Evidence: `citius-core/errors/codes.go:10`, `citius-core/errors/codes.go:28`,
`citius-server/internal/grpc/status/status.go:41`.
There are no implemented stale-version/serialization/Aborted domain codes
just because older database plans mention them.

Only the outermost domain `Message` reaches the client, including an
intentionally empty message; Op and inner details do not. Unexpected non-domain
errors are logged and sent as `Internal: internal error`. This lossy mapping
cannot reconstruct internal domain distinctions for a future remote port.
Evidence: `citius-server/internal/grpc/status/status.go:41`,
`citius-server/internal/grpc/status/status.go:49`,
`citius-server/internal/grpc/status/status_test.go:106`,
`citius-server/docs/design-2026/RETAIN_FOLLOWUPS_PLAN.md:16`.

## Crypto metadata and output ownership

| Field / invariant | Contract |
|---|---|
| `OperationMetadata.key_version` | Core identifies the actual version used; provider does not choose it. |
| `provider_output` | Preserve typed output and encoding alongside ciphertext/signature; later decrypt/verify receives it. |
| `api_version` | Empty means initial `1.0`; source describes additive minor and breaking major changes. Current handlers do not comprehensively reject unsupported versions. |
| `user_context` | Copied user data, not cryptographically authenticated. Use AEAD associated data for authenticated application context. |
| `digest_hash` | DigestSign records the digest's hash; DigestVerify reads it from metadata, not an independently chosen second input. |
| Successful provider output | `algorithm_output` must be explicitly set, including `no_output` when there are no generated parameters. Missing output is a provider contract failure. |
| Verification mismatch | `Valid=false` and nil error for an invalid signature; malformed inputs/unsupported algorithms may still return errors. |
| Shared messages | Clone catalogue messages and user-context maps before returning mutable in-process responses. |

Evidence: `api/proto/messages/metadata.proto:276`,
`api/proto/messages/metadata.proto:289`, `api/proto/messages/metadata.proto:315`,
`api/proto/messages/metadata.proto:337`, `api/proto/messages/metadata.proto:345`,
`api/proto/messages/metadata.proto:354`, `citius-core/service/provider_output.go:19`,
`citius-server/internal/grpc/crypto/crypto_handler.go:72`,
`citius-server/internal/grpc/crypto/crypto_handler.go:148`,
`citius-server/internal/grpc/crypto/crypto_handler.go:160`,
`citius-server/internal/grpc/crypto/crypto_handler.go:225`,
`citius-server/internal/grpc/discovery/list_templates.go:94`.

Seven provider output arms are exercised by reflection/wire tests: no-output,
AEAD, block cipher, counter mode, stream cipher, KDF and vendor output. These
tests detect an added arm without matching cases; they do not prove algorithm
correctness or cover every real backend. Current AES-CTR providers use the
block-cipher output helper, despite the source describing a counter-mode arm;
preserve compatibility until a coordinated migration is specified.
Evidence: `citius-server/test/smoke/provider/smoke_test.go:205`,
`citius-server/internal/provider/openssl/provider.go:429`.

## Southbound provider and persistence contract

Provider protos import typed API `AlgorithmDetails`. Backend implementations
switch on its algorithm oneof; algorithm identity is not inferred from key
bytes or an arbitrary string dispatch table. Unsupported capabilities return
domain NotImplemented. The normal compiled providers implement generation,
sign/verify, digest sign/verify and symmetric encrypt/decrypt; a proto RPC or
optional port alone does not mean every backend implements MAC/random/wrapping.

`GenerateKeyResponse` is **persisted in full** inside a core key version's
opaque payload, not only its key_material bytes. Its field numbers are
storage-load-bearing. Do not renumber/reuse them or assume a new encoding can
be guessed for old stored keys. Generation uses explicit no-output without an
artifact encoding; separate typed fields declare private/public key formats.
Evidence: `citius-server/proto/server/provider/key_management.proto:19`,
`citius-server/proto/server/provider/key_management.proto:35`,
`citius-server/proto/server/provider/key_management.proto:39`,
`citius-server/proto/server/provider/key_management.proto:56`,
`citius-server/proto/server/provider/key_management.proto:60`,
`citius-server/internal/provider/software/encoding.go:56`.

| Material | Current software/OpenSSL representation |
|---|---|
| ECDSA private | SEC1 |
| RSA, Ed25519, ML-DSA private | PKCS#8; ML-DSA representation wraps the seed |
| Symmetric private | RAW bytes |
| Asymmetric public | SPKI for conventional algorithms; ML-DSA RAW |
| Sign/digest sign input | Private encoding from generated/stored material |
| Verify/digest verify input | Public encoding, not the private format enum |
| Transfer advertisement | Compatible stored-payload channels only; this is not an implemented export/import/wrap operation |

Evidence: `citius-server/internal/provider/software/encoding.go:18`,
`citius-server/internal/provider/software/encoding.go:38`,
`citius-server/internal/provider/openssl/encoding.go:18`,
`citius-server/proto/server/provider/crypto.proto:61`,
`citius-server/proto/server/provider/crypto.proto:97`.

Core key/version and policy wrappers deserialize core store protos; the
template adapter persists API `TemplateInfo` directly. Plaintext/ciphertext
fields are schema capacity, not implemented encryption. Store round-trip
tests with fake ciphertext are serialization tests only.
Evidence: `citius-server/vault-storage/key/vault_repository.go:203`,
`citius-server/vault-storage/policy/vault_repository.go:44`,
`citius-server/vault-storage/template/vault_registry.go:54`,
`citius-server/test/smoke/store/smoke_test.go:101`.

## Exported Go and configuration surfaces

`embed.Config`, `embed.Services`, `embed.Core`, `embed.New(ctx, cfg)` and its
seven handler accessors are the public in-process boundary. Accessors return
generated service interfaces or nil for unselected services. No Channel,
ClientConn or automatic network-auth chain is exposed. Default storage is
ephemeral; there is no public store injection or provider-close lifecycle.
Evidence: `citius-server/embed/embed.go:25`, `citius-server/embed/embed.go:41`,
`citius-server/embed/embed.go:53`, `citius-server/embed/embed.go:60`,
`citius-server/embed/embed.go:85`, `citius-server/internal/cmd/server/wire.go:72`.

Internal composition exports are usable inside this Go module, not a public
API external consumers should name: `Config`, `FactorySet`, `Services`,
`WireFactorySet`, `BuildHandlers`, `RegisterAll` and `NewTestableServer`.
Adapter constructors expose current local functional options; new remote
ports should not transmit them.
Evidence: `citius-server/internal/cmd/server/deployment.go:60`,
`citius-server/internal/cmd/server/deployment.go:229`,
`citius-server/internal/cmd/server/testable.go:45`,
`citius-server/vault-storage/key/vault_repository.go:58`.

The auth environment is a runtime contract: `AUTH_ENABLED`, `ZITADEL_ISSUER`,
`INTROSPECT_ID`, `INTROSPECT_SECRET`, `ZITADEL_INSECURE`, `CACHE_TTL_SECONDS`,
`CACHE_MAX_ENTRIES`, `EXPECTED_AUDIENCE`. Main also accepts TLS/catalog/FIPS,
reflection and health flags. Auth is enabled only by literal `true`; enabled
auth requires TLS. See `security.md` for defaults and caveats.
Evidence: `citius-server/internal/auth/config.go:16`,
`citius-server/internal/auth/config.go:93`,
`citius-server/internal/cmd/server/main/main.go:35`,
`citius-server/internal/cmd/server/main/main.go:79`.

## Generation and release discipline

- `make proto` generates only `proto/server`; `proto/api` remains for imports.
  It does not update the published API dependency or canonical store binding.
- `gen/` is ignored. Edit source protos and publish their owning generated
  module; never hand-edit or stage server-generated artifacts.
- Provider `provider-v*` publishing lints/generates `server/provider`, assembles
  the generated-only module, builds it and opens a human-reviewed PR. Do not
  trigger publishing or force-push as part of read-only review.
- Preserve field numbers and oneof/zero-value semantics; reserve deletions.
  Run an actual compatibility comparison when changing contracts: current
  server CI has Buf lint, **not** Buf breaking.
- Semver/pins document dependency selection, not a promise of stable production
  persistence; the README explicitly warns that interfaces/wire formats evolve.

Evidence: `citius-server/Makefile:201`, `citius-server/.gitignore:31`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:17`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:43`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:47`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:119`,
`api/proto/messages/key_management.proto:168`, `citius-server/Makefile:181`,
`citius-server/README.md:11`.