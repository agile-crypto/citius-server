# Architecture and Boundary-pattern validation

## Current module boundaries

The server has two local modules: `github.com/agile-crypto/citius-server` and
`github.com/agile-crypto/vault-storage`. The latter is co-located and replaced
in `go.mod`; `go.work` uses only these two. Sibling core/API/provider/native
repositories are not automatically selected by this workspace file.
Evidence: `citius-server/go.mod`; `citius-server/go.work`,
`citius-server/vault-storage/go.mod`.

| Layer | Owner | Current dependencies and responsibility |
|---|---|---|
| API source and bindings | `api/proto`, published `citius-api-go` | Northbound messages, services and typed algorithm vocabulary. Compare the source with the bindings pinned in `go.mod` before relying on a field or RPC. |
| Domain and use cases | Published `citius-core` at the `go.mod` version | Root vocabulary/errors; key, policy, provider, template and crypto contexts; `service/` coordinates use cases. |
| Adapters | `vault-storage`, `internal/provider`, `internal/auth`, `internal/grpc/authz` | Vault storage views, software/OpenSSL backends and Zitadel integration implement lower-layer contracts. |
| Composition and transport | `internal/cmd/server`, `internal/grpc`, `embed` | Select services, construct factories, authorize/translate requests, expose gRPC or direct-call handlers. |

Import direction is **consumer → dependency**: server → adapters/core → API
bindings. Core does not import the server or infrastructure adapters. The repo
order is in `citius-plans/DESIGN_GOALS.md` (§ How the repos fit together).
No server lint rule checks this direction; it is review.

## Bounded contexts and composition

| Context | Domain ownership | Server use |
|---|---|---|
| Key | Roots, versions, read/write repositories, lifecycle | Key orchestrator factory; `vault-storage/key` implementation |
| Policy | Policy document, repository, evaluator, engine | Policy engine factory; injected into key/crypto orchestration |
| Provider | `Backend`, optional primitive capabilities, registry, instance port | Concrete software/OpenSSL implementations; read-only compiled instance catalogue |
| Template | Catalogue loading, scope matching and selection | Startup-loaded shared `vault-storage/template.VaultRegistry` |
| Crypto | Request/result and session vocabulary | Core crypto orchestrator; streaming transport is still a stub |
| Application | Cross-context coordination | `internal/app.ValidateAllProviders` checks catalogue/capability consistency |

`internal/service` is currently provider-coupled **test code** using core
orchestrators; it is not the old production service layer. New business logic
belongs in core, not in a rebuilt server-local domain directory.
Evidence: `citius-server/go.mod`; `citius-server/internal/app/validate.go` (`ValidateProviderCapabilities`),
`citius-server/internal/app/validate.go` (`ValidateAllProviders`),
`citius-server/internal/cmd/server/wire.go` (`buildVaultKeyOrchestrator`).

`FactorySet` names all capabilities and belongs at the composition root.
`Services.Validate` rejects no enabled services or missing factories/checks.
`BuildHandlers` constructs the selected handlers; `RegisterAll` registers
them. `ServedServices` enables key management, crypto, policy, discovery and
provider only. Selecting a smaller `Services` value does not shrink the Go
import graph of this full composition package.
Evidence: `citius-server/internal/cmd/server/deployment.go` (`FactorySet`),
`citius-server/internal/cmd/server/deployment.go` (`ServedServices`),
`citius-server/internal/cmd/server/deployment.go` (`Services.Validate`),
`citius-server/internal/cmd/server/deployment.go` (`BuildHandlers`),
`citius-server/internal/cmd/server/deployment.go` (`RegisterAll`).

## Request flow and lifetime

1. Network `main` installs the configured Zitadel interceptor chain and TLS.
2. A named-resource handler calls its injected authorization check.
3. It rejects unsupported input and builds core request/spec values.
4. Its factory supplies a request-specific orchestrator/engine backed by
   repositories over the shared store.
5. Core applies policy, lifecycle, scope and provider-capability rules.
6. The provider validates its southbound request, then runs cryptography.
7. The adapter reads/writes store records; the handler returns metadata and
   maps domain errors through the one status package.

This is the intended sequence, not a claim that every method follows it
exactly. `CreateKey` and `TransformKey` construct the factory result before
conversion. `ListKeys` loads the collection before per-item resource filtering.
See `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.CreateKey`),
`citius-server/internal/grpc/keymanagement/list_keys.go` (`KeyManagementHandler.ListKeys`) and
`citius-server/internal/grpc/crypto/crypto_handler.go` (`extractSigningScopeParams`).

Startup constructs shared template and provider registries. Key, crypto and
policy factories construct new repositories/engines on each call, but capture
startup `ctx` instead of their argument. Operations still receive the request
context; it is construction context that is wrong. Factories also omit a shared
repository lock. Shared `logical.InmemStorage` does not make a multi-record
write atomic. Evidence: `citius-server/internal/cmd/server/wire.go` (`wireFactoriesWithStorage`),
`citius-server/internal/cmd/server/wire.go` (`wireFactoriesWithStorage`),
`citius-server/internal/cmd/server/wire.go` (`buildVaultKeyOrchestrator`),
`citius-server/vault-storage/key/vault_options.go` (`getVaultRepositoryOpts`).

## Mechanically checked imports

`.golangci.yml` on main has one depguard rule, `no-test-deps-in-prod`, which
denies `github.com/stretchr/testify` in non-test Go. Nothing mechanically
keeps handlers away from repositories, storage, concrete providers, Vault or
ossl-go. Evidence: `citius-server/.golangci.yml` (`linters.settings.depguard.rules`).

Core `provider` ports and `citius-provider-go/gen/provider` are legitimate in
handlers: `ProviderInfo` is part of the core provider description contract,
not a route to a concrete backend. `internal/grpc/authz` deliberately imports
auth; the handlers receive only check function types. Handler imports,
caching, conversion placement, context forwarding and log redaction are
review checks here. A `grpc-handlers-thin` rule is proposed in
`citius-plans/GOLDEN_RULES.md` (§ 7. Mechanical checks) but not on main.

## Boundary-pattern mapping

Baseline: the patterns in [citius-boundary-pattern](../../citius-boundary-pattern/SKILL.md).
This comparison is about implemented mechanics, not names or imported modules.

| Pattern | Status | Where used / specific deviation | Evidence |
|---|---|---|---|
| Layered architecture / ports and adapters | Mostly used | Domain/use cases extracted to core; storage adapter extracted. Providers/auth remain server packages. | `citius-server/go.mod` |
| Repository per domain | Used, simplified | Adapters satisfy core interfaces and own prefixed storage views. No Boundary `db.Reader`/`Writer`/KMS/limit bundle. | `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository`) |
| Narrow read/write repository ports | Used for key | Core splits read/write interfaces; adapter implements both. Policy uses its existing combined port. | `citius-core/key/repository.go` (`ReadOnlyRepository`) |
| Functional options | Used locally | Key adapter options have private configuration/defaults and exported `With*`; OpenSSL has `Option`, `WithName`, `WithFIPS`. Composition uses explicit config/factory values. | `citius-server/vault-storage/key/vault_options.go` (`VaultRepositoryOption`, `getVaultRepositoryOpts`); `citius-server/internal/provider/openssl/options.go` (`Option`) |
| Full Boundary option conventions | Partial | Adapter option fields lack Boundary's `with` prefix; `WithLock(nil)` and some nil option inputs are not guarded. Do not impose nonexistent validation. | `citius-server/vault-storage/key/vault_options.go` (`getVaultRepositoryOpts`, `WithLock`); `citius-server/internal/provider/openssl/provider.go` (`New`) |
| Storage proto → domain wrapper → API model | Used, with catalogue exception | Key/version and policy deserialize core store records into domain wrappers. Template registry persists `TemplateInfo` directly. | `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.getKey`); `citius-server/vault-storage/policy/vault_repository.go` (`VaultRepository.PutPolicy`); `citius-server/vault-storage/template/vault_registry.go` (`VaultRegistry.Register`) |
| KMS/struct wrapping; ciphertext-only persistence | Not implemented | Schema has plaintext/ciphertext/wrapping fields; adapter directly marshals current records. No live wrapper or `SealWrap` flag in the server adapter. | `citius-core/proto/store/key.proto` (`KeyVersion.ct_key_material`, `KeyVersion.key_material`); `citius-server/vault-storage/key/vault_repository.go` (`put`) |
| Per-request factories | Used, incomplete | Handlers store factories, but construction captures startup context and independent locks. | `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler`); `citius-server/internal/cmd/server/wire.go` (`wireFactoriesWithStorage`) |
| Request-specific Vault mount binding | Stub only | Tagged `VaultProviders.Bind` panics; normal server always uses in-memory storage. | `citius-server/internal/app/vault/vault_wiring.go` (`VaultProviders.Bind`); `citius-server/internal/cmd/server/wire.go` (`WireFactorySet`) |
| Structured domain errors with operation context | Used | Core New/Wrap; transport mapping hides Op and inner causes. No Boundary event error sink. | `citius-core/errors/errors.go` (`Op`); `citius-server/internal/grpc/status/status.go` (`ToStatusError`) |
| Thin authorized service handlers | Mostly used | Named-resource checks before I/O; list filtering after read; local scope-oneof mapping exists. | `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler.CreateKey`); `citius-server/internal/grpc/keymanagement/list_keys.go` (`KeyManagementHandler.visibleKeys`); `citius-server/internal/grpc/crypto/crypto_handler.go` (`extractSigningScopeParams`) |
| Compile-time service completeness | Different choice | Interface assertions plus `Unimplemented*Server` preserve forward compatibility; unlike Boundary's Unsafe embedding, new inherited RPCs can remain unimplemented. | `citius-server/internal/grpc/keymanagement/key_management_handler.go` (`KeyManagementHandler`) |
| Transactions, retry/backoff, optimistic CAS | Not implemented | Key writes use locks and best-effort rollback, not transactions. Policy expected-version read/write is non-atomic. | `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.CreateKey`, `VaultRepository.AddVersion`); `citius-server/internal/grpc/policy/crypto_policy_handler.go` |
| DB-managed timestamps / GORM | Not implemented in server | Adapter sets timestamps in Go. `@gotags` comments are not a working ORM or tag-injection generator. | `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository.putKey`); `citius-core/proto/store/key.proto` (`KeyVersion.key_material`); `citius-server/proto/buf.gen.yaml` (`plugins["buf.build/protocolbuffers/go"]`) |
| Field masking / MaskManager | Not implemented | Policy update replaces the whole JSON document. No general API-to-store field mask layer. | `citius-server/internal/grpc/policy/crypto_policy_handler.go` |
| Oplog tickets, classified events and audit sinks | Not implemented | Main installs auth/TLS and handlers, not an audit event pipeline; ordinary logs and response metadata are not a durable audit trail. | `citius-server/internal/cmd/server/main/main.go` (`main`) |

## Storage layout

| Adapter | Views / record shape | Important behavior |
|---|---|---|
| Key | `key/`, `key_version/`, `key_name_to_id/`; core `Key`/`KeyVersion` | Create writes name index, root and initial version; AddVersion writes version then parent; cleanup is best effort. |
| Policy | `policy/`; core `StoredPolicy` | Whole-record overwrite; per-repository lock, no CAS parameter at storage boundary. |
| Provider | `provider_instance/`; core `StoredProviderInstance` | Adapter exists but default instance CRUD is not wired to it. |
| Template | `template/`; API `TemplateInfo` | Shared after startup; Get deserializes a copy; List suppresses storage/decode errors. |

Evidence: `citius-server/vault-storage/key/vault_repository.go` (`VaultRepository`),
`citius-server/vault-storage/policy/vault_repository.go` (`NewVaultRepository`),
`citius-server/vault-storage/provider/vault_repository.go` (`NewVaultRepository`),
`citius-server/vault-storage/template/vault_registry.go` (`NewVaultRegistry`),
`citius-server/vault-storage/template/vault_registry.go` (`VaultRegistry.List`),
`citius-server/internal/cmd/server/wire.go` (`noopInstanceManager.Create`).

## Public embedding and design precedence

`embed.New` returns direct handlers typed as generated service interfaces.
There is no socket, in-process gRPC channel or automatic network interceptor
chain. It always uses the default ephemeral wiring and requires OpenSSL even
when a small service subset is selected. Its public values do not expose an
`internal` type. Evidence: `citius-server/embed/embed.go` (`Config`),
`citius-server/embed/embed.go` (`New`, `Core.KeyManagementHandler`).

Prefer current code over design text. The server's design notes under
`docs/` are excluded from git and are not evidence. Current direction:

- Canonical store protos live in core (`citius-core/proto/store/key.proto`);
  the server's `proto/server/store` copy is a stale duplicate.
- Embedding uses direct handler calls, not a channel (`citius-server/embed/embed.go` (`New`)).
- Requirements for **new** remotable ports (R1.9) are in
  `citius-plans/GOLDEN_RULES.md` (§ 1. Layering (DDD)); they are not proof that
  every current port has errors, pagination, transaction semantics or a
  remote implementation.

Unfixed disagreements are recorded in `findings.md`.