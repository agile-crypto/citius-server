# Contracts and compatibility

## Source ownership is not the same as runtime version

| Surface | Authoritative source | Server's current consumption |
|---|---|---|
| Northbound crypto API | `api/proto` | `citius-api-go` at the `go.mod` version; do not generate a second API Go identity in server. |
| Southbound provider messages/services | `citius-server/proto/server/provider` | `citius-provider-go` at the `go.mod` version; local generation feeds its publishing workflow. |
| Domain/ports and persistence records | `citius-core`, including `proto/store` → `store` | Published core at the `go.mod` version, not automatically core `main` or a sibling checkout. |
| Vault persistence adapter | Co-located `vault-storage` module | Root `replace` points to `./vault-storage`; it pins its own API and core versions in its `go.mod`. |
| Native crypto bridge | `ossl-go` | Published module at the `go.mod` version; concrete OpenSSL provider owns its context. |

Evidence: `citius-server/go.mod`; `citius-server/vault-storage/go.mod`;
`api/proto/services/key_management_service.proto`,
`citius-server/proto/server/provider/key_management.proto`,
`citius-core/proto/store/key.proto`.

The API source on main still carries `provider_configuration` on create/import
requests and the `extractable` bool on `KeyMetadata` and `KeyState`; the pinned
bindings expose the same fields. Handlers reject provider configuration
because nothing consumes it. A future exportability model must land in `api`,
the bindings and core together before handlers use it.
Evidence: `api/proto/messages/key_management.proto` (`CreateKeyRequest`, `KeyMetadata`, `KeyState`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`rejectUnconsumedCreateFields`).

`citius-server/proto/api` is a stale import-resolution copy, not API authority.
For example, current source has `UpdateKeyState`; the local service copy lacks
it. `proto/server/store` is also a stale duplicate: production adapters import
core store records. Do not update those duplicates as a substitute for a
coordinated API/core change.
Evidence: `api/proto/services/key_management_service.proto` (`UpdateKeyState`),
`citius-server/proto/api/services/key_management_service.proto` (`KeyManagementService`),
`citius-server/proto/server/store/key.proto`,
`citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.getKey`).

## Northbound gRPC surface

The proto package is `caas.crypto.v1`; Go messages/types/services are separate
generated packages from `citius-api-go`. Five services are registered by the
normal binary. The methods below have handler implementations;
generated interface completeness is not implementation completeness.
Evidence: `api/proto/services/key_management_service.proto`,
`citius-server/internal/cmd/server/deployment.go` (`ServedServices`).

| Service | Implemented methods | Important limits |
|---|---|---|
| KeyManagement | `CreateKey`, `ReadKey`, `ListKeys`, `TransformKey`, `MigrateKey`, `ValidateKeyOperation` | Validation implements migrate intent only. Delete, rotate, policy update, export/import and inherited state update are unimplemented. |
| Crypto | `Encrypt`, `Decrypt`, `Sign`, `Verify`, `DigestSign`, `DigestVerify` | MAC, Digest, XOF, random and streaming are not implemented northbound. |
| CryptoPolicy | `CreateCryptoPolicy`, `ReadCryptoPolicy`, `UpdateCryptoPolicy` | JSON only; full document replacement; no atomic expected-version CAS. Delete/list/evaluate/batch-evaluate unimplemented. |
| AlgorithmDiscovery | `ListTemplates`, `GetTemplate`, `ListScopes` | Reads the configured catalogue; returned template messages are cloned. |
| Provider | `ListProviders`, `GetProvider`, `ListProviderInstances`, `GetProviderInstance`, `MatchProviders` | Compiled registry only; register/update/delete instance RPCs unimplemented. |

Evidence: `citius-server/README.md` (§ What works today),
`citius-server/README.md` (§ What works today),
`citius-server/README.md` (§ What works today),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.DeleteKey`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.ValidateKeyOperation`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.ExportKey`),
`citius-server/internal/grpc/provider/provider_handler.go` (`ProviderHandler.RegisterProviderInstance`).

`KeyEstablishmentService` and `StreamingCryptoService` have constructors and
interfaces but remain stub handlers and are excluded from `ServedServices`.
Handlers embed `Unimplemented*Server`; callers receive standard Unimplemented
errors for inherited or explicit stubs. Do not replace these with panic stubs
or silently successful no-ops.
Evidence: `citius-server/internal/cmd/server/deployment.go` (`ServedServices`),
`citius-server/internal/grpc/keyestablishment/key_establishment_handler.go` (`KeyEstablishmentHandler.WrapKey`),
`citius-server/internal/grpc/streaming/streaming_crypto_handler.go` (`StreamingCryptoHandler.EncryptInit`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler`).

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

Evidence: `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.CreateKey`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`rejectUnconsumedCreateFields`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.TransformKey`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.MigrateKey`),
`citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.ValidateKeyOperation`),
`citius-server/internal/grpc/policy/crypto_policy_handler.go`,
`citius-server/internal/grpc/policy/crypto_policy_handler.go` (`checkFormat`),
`citius-server/internal/grpc/provider/match.go` (`ProviderHandler.MatchProviders`).

### Listing semantics

Transport paging uses a decimal offset token after sorting the complete
collection; clients must treat it as opaque. Negative sizes, malformed or
out-of-range tokens fail. Page size zero returns all remaining matches.
It is not a durable cursor/snapshot and does not bound underlying storage work.

`ListKeys` filters provider, policy and lifecycle state; scope filtering is
rejected. Resource PermissionDenied filters out that item, other auth failures
fail the call. Templates and providers have their own filters; provider
requirements are matched in core rather than reimplemented in the handler.
Evidence: `citius-server/internal/grpc/paging/paging.go` (`Window`),
`citius-server/internal/grpc/keymanagement/list_keys.go` (`KeyManagementHandler.ListKeys`),
`citius-server/internal/grpc/keymanagement/list_keys.go` (`KeyManagementHandler.visibleKeys`),
`citius-server/internal/grpc/discovery/list_templates.go` (`AlgorithmDiscoveryHandler.ListTemplates`),
`citius-server/internal/grpc/provider/providers.go` (`ProviderHandler.ListProviders`),
`citius-server/internal/grpc/provider/instances.go` (`ProviderHandler.ListProviderInstances`).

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

Evidence: `citius-core/errors/codes.go` (`CodeInternal`, `GRPCCode`),
`citius-server/internal/grpc/status/status.go` (`ToStatusError`).
There are no implemented stale-version/serialization/Aborted domain codes
just because older database plans mention them.

Only the outermost domain `Message` reaches the client, including an
intentionally empty message; Op and inner details do not. Unexpected non-domain
errors are logged and sent as `Internal: internal error`. This lossy mapping
cannot reconstruct internal domain distinctions for a future remote port.
Evidence: `citius-server/internal/grpc/status/status.go` (`ToStatusError`),
`citius-server/internal/grpc/status/status.go` (`ToStatusError`),
`citius-server/internal/grpc/status/status_test.go` (`TestToStatusError_WrappedDomainError_ExposesOnlyOuterMessage`),
`citius-plans/GOLDEN_RULES.md` (§ 2. Errors).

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

Evidence: `api/proto/messages/metadata.proto` (`ProviderOutput`),
`api/proto/messages/metadata.proto` (`ProviderOutput`, `OperationMetadata.key_version`),
`api/proto/messages/metadata.proto` (`OperationMetadata.api_version`, `OperationMetadata`),
`api/proto/messages/metadata.proto` (`OperationMetadata.digest_hash`); `citius-core/service/key/provider_output.go` (`requireProviderOutput`),
`citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Decrypt`),
`citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Verify`),
`citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.Verify`),
`citius-server/internal/grpc/crypto/crypto_handler.go` (`CryptoHandler.DigestVerify`),
`citius-server/internal/grpc/discovery/list_templates.go` (`templateInfo`).

Every provider output arm is exercised by reflection/wire tests: no-output,
AEAD, block cipher, counter mode, stream cipher, KDF and vendor output. These
tests detect an added arm without matching cases; they do not prove algorithm
correctness or cover every real backend. Current AES-CTR providers use the
block-cipher output helper, despite the source describing a counter-mode arm;
preserve compatibility until a coordinated migration is specified.
Evidence: `citius-server/test/smoke/provider/smoke_test.go` (`TestProviderOutput_algorithmOutputArms`),
`citius-server/internal/provider/openssl/provider.go` (`Provider.Encrypt`).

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
Evidence: `citius-server/proto/server/provider/key_management.proto` (`GenerateKeyRequest`),
`citius-server/proto/server/provider/key_management.proto` (`GenerateKeyRequest`),
`citius-server/proto/server/provider/key_management.proto` (`GenerateKeyResponse`),
`citius-server/proto/server/provider/key_management.proto` (`GenerateKeyResponse.key_material_encoding`),
`citius-server/proto/server/provider/key_management.proto` (`GenerateKeyResponse.public_key_encoding`),
`citius-server/internal/provider/software/encoding.go` (`generatedKey`).

| Material | Current software/OpenSSL representation |
|---|---|
| ECDSA private | SEC1 |
| RSA, Ed25519, ML-DSA private | PKCS#8; ML-DSA representation wraps the seed |
| Symmetric private | RAW bytes |
| Asymmetric public | SPKI for conventional algorithms; ML-DSA RAW |
| Sign/digest sign input | Private encoding from generated/stored material |
| Verify/digest verify input | Public encoding, not the private format enum |
| Transfer advertisement | Compatible stored-payload channels only; this is not an implemented export/import/wrap operation |

Evidence: `citius-server/internal/provider/software/encoding.go` (`privateKeyEncoding`),
`citius-server/internal/provider/software/encoding.go` (`Provider.TransferCapabilities`),
`citius-server/internal/provider/openssl/encoding.go` (`privateKeyEncoding`),
`citius-server/proto/server/provider/crypto.proto` (`SignRequest.key_material_encoding`),
`citius-server/proto/server/provider/crypto.proto` (`VerifyRequest.key_material_encoding`).

Core key/version and policy wrappers deserialize core store protos; the
template adapter persists API `TemplateInfo` directly. Plaintext/ciphertext
fields are schema capacity, not implemented encryption. Store round-trip
tests with fake ciphertext are serialization tests only.
Evidence: `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.getKey`),
`citius-server/vault-storage/policy/vault_repository.go` (`VaultRepository.PutPolicy`),
`citius-server/vault-storage/template/vault_registry.go` (`VaultRegistry.Register`),
`citius-server/test/smoke/store/smoke_test.go` (`TestKeyVersion_fourFields_ciphertext`).

## Exported Go and configuration surfaces

`embed.Config`, `embed.Services`, `embed.Core`, `embed.New(ctx, cfg)` and its
its handler accessors are the public in-process boundary. Accessors return
generated service interfaces or nil for unselected services. No Channel,
ClientConn or automatic network-auth chain is exposed. Default storage is
ephemeral; there is no public store injection or provider-close lifecycle.
Evidence: `citius-server/embed/embed.go` (`Config`, `Services`),
`citius-server/embed/embed.go` (`Core`, `New`),
`citius-server/embed/embed.go` (`Core.KeyManagementHandler`); `citius-server/internal/cmd/server/wire.go` (`WireFactorySet`).

Internal composition exports are usable inside this Go module, not a public
API external consumers should name: `Config`, `FactorySet`, `Services`,
`WireFactorySet`, `BuildHandlers`, `RegisterAll` and `NewTestableServer`.
Adapter constructors expose current local functional options; new remote
ports should not transmit them.
Evidence: `citius-server/internal/cmd/server/deployment.go` (`FactorySet`),
`citius-server/internal/cmd/server/deployment.go` (`BuildHandlers`),
`citius-server/internal/cmd/server/testable.go` (`NewTestableServer`),
`citius-server/vault-storage/key/vault_repository.go` (`NewVaultRepository`).

The auth environment is a runtime contract: `AUTH_ENABLED`, `ZITADEL_ISSUER`,
`INTROSPECT_ID`, `INTROSPECT_SECRET`, `ZITADEL_INSECURE`, `CACHE_TTL_SECONDS`,
`CACHE_MAX_ENTRIES`, `EXPECTED_AUDIENCE`. Main also accepts TLS/catalog/FIPS,
reflection and health flags. Auth is enabled only by literal `true`; enabled
auth requires TLS. See `security.md` for defaults and caveats.
Evidence: `citius-server/internal/auth/config.go`,
`citius-server/internal/auth/config.go` (`LoadFromEnv`),
`citius-server/internal/cmd/server/main/main.go` (`main`),
`citius-server/internal/cmd/server/main/main.go` (`main`).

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

Evidence: `citius-server/Makefile` (target `proto`); `citius-server/.gitignore`,
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`on.push.tags`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["buf lint"].run`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["buf generate"].run`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["Open PR against citius-provider-go"].run`),
`api/proto/messages/key_management.proto` (`KeyMetadata`); `citius-server/Makefile` (target `lint-proto`),
`citius-server/README.md` (§ Citius Server).