# Architecture and Boundary-pattern validation

## Current module boundaries

The server has two local modules: `github.com/agile-crypto/citius-server` and
`github.com/agile-crypto/vault-storage`. The latter is co-located and replaced
in `go.mod`; `go.work` uses only these two. Sibling core/API/provider/native
repositories are not automatically selected by this workspace file.
Evidence: `citius-server/go.mod:116`, `citius-server/go.work:3`,
`citius-server/vault-storage/go.mod:3`.

| Layer | Owner | Current dependencies and responsibility |
|---|---|---|
| API source and bindings | `api/proto`, published `citius-api-go` | Northbound messages, services and typed algorithm vocabulary. Source and the server's `v0.3.0` bindings differ. |
| Domain and use cases | Published `citius-core v0.4.2` | Root vocabulary/errors; key, policy, provider, template and crypto contexts; `service/` coordinates use cases. |
| Adapters | `vault-storage`, `internal/provider`, `internal/auth`, `internal/grpc/authz` | Vault storage views, software/OpenSSL backends and Zitadel integration implement lower-layer contracts. |
| Composition and transport | `internal/cmd/server`, `internal/grpc`, `embed` | Select services, construct factories, authorize/translate requests, expose gRPC or direct-call handlers. |

Import direction is **consumer → dependency**: server → adapters/core → API
bindings. Core does not import the server or infrastructure adapters. This is
the four-layer design in `citius-server/docs/design-2026/CODE_SHARING_MODULE_TOPOLOGY.md:122`.
Actual server and adapter imports were inspected with read-only `go list`;
these confirm the separation, not all future remotability requirements.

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
Evidence: `citius-server/go.mod:9`, `citius-server/internal/app/validate.go:30`,
`citius-server/internal/app/validate.go:85`,
`citius-server/internal/cmd/server/wire.go:232`.

`FactorySet` names all capabilities and belongs at the composition root.
`Services.Validate` rejects no enabled services or missing factories/checks.
`BuildHandlers` constructs the selected handlers; `RegisterAll` registers
them. `ServedServices` enables key management, crypto, policy, discovery and
provider only. Selecting a smaller `Services` value does not shrink the Go
import graph of this full composition package.
Evidence: `citius-server/internal/cmd/server/deployment.go:60`,
`citius-server/internal/cmd/server/deployment.go:107`,
`citius-server/internal/cmd/server/deployment.go:129`,
`citius-server/internal/cmd/server/deployment.go:229`,
`citius-server/internal/cmd/server/deployment.go:289`.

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
See `citius-server/internal/grpc/keymanagement/key_management_handler.go:49`,
`citius-server/internal/grpc/keymanagement/list_keys.go:40` and
`citius-server/internal/grpc/crypto/crypto_handler.go:298`.

Startup constructs shared template and provider registries. Key, crypto and
policy factories construct new repositories/engines on each call, but capture
startup `ctx` instead of their argument. Operations still receive the request
context; it is construction context that is wrong. Factories also omit a shared
repository lock. Shared `logical.InmemStorage` does not make a multi-record
write atomic. Evidence: `citius-server/internal/cmd/server/wire.go:76`,
`citius-server/internal/cmd/server/wire.go:93`,
`citius-server/internal/cmd/server/wire.go:232`,
`citius-server/vault-storage/key/vault_options.go:20`.

## Mechanically checked imports

The reviewed `.golangci.yml` has only two active depguard rules. Both are lax
deny-lists, not a full layered allow-list.

| Rule | Scope | Prohibited imports / limitation |
|---|---|---|
| `grpc-handlers-thin` | Non-test `**/internal/grpc/**` | Core `key`/`store`; server `internal/storage`, `db`, `provider`, `app`; `github.com/hashicorp/vault`; `ossl-go`. |
| `no-test-deps-in-prod` | Non-test Go | `github.com/stretchr/testify`. |

Evidence: `citius-server/.golangci.yml:37`, `citius-server/.golangci.yml:63`.
Core `provider` ports and `citius-provider-go/gen/provider` are allowed:
`ProviderInfo` is part of the core provider description contract, not a route
to a concrete backend. `internal/grpc/authz` deliberately imports auth; the
handlers receive only check function types. Caching, conversion placement,
context forwarding, cross-module sibling rules and log redaction remain review
checks here. Old core leaf/sibling depguard rules are no longer server rules.

## Boundary-pattern mapping

Baseline: `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Overview design patterns.md:5`
through its repository, wrapping, transaction and observability sections.
This comparison is about implemented mechanics, not names or imported modules.

| Pattern | Status | Where used / specific deviation | Evidence |
|---|---|---|---|
| Layered architecture / ports and adapters | Mostly used | Domain/use cases extracted to core; storage adapter extracted. Providers/auth remain server packages. | `citius-server/go.mod:9`; `citius-server/go.mod:116` |
| Repository per domain | Used, simplified | Adapters satisfy core interfaces and own prefixed storage views. No Boundary `db.Reader`/`Writer`/KMS/limit bundle. | `citius-server/vault-storage/key/vault_repository.go:18`; `citius-server/vault-storage/key/vault_repository.go:34` |
| Narrow read/write repository ports | Used for key | Core splits read/write interfaces; adapter implements both. Policy uses its existing combined port. | `citius-core/key/repository.go:14`; `citius-core/key/repository.go:36` |
| Functional options | Used locally | Key adapter options have private configuration/defaults and exported `With*`; OpenSSL has `Option`, `WithName`, `WithFIPS`. Composition uses explicit config/factory values. | `citius-server/vault-storage/key/vault_options.go:9`; `citius-server/vault-storage/key/vault_options.go:18`; `citius-server/internal/provider/openssl/options.go:10` |
| Full Boundary option conventions | Partial | Adapter option fields lack Boundary's `with` prefix; `WithLock(nil)` and some nil option inputs are not guarded. Do not impose nonexistent validation. | `citius-server/vault-storage/key/vault_options.go:20`; `citius-server/vault-storage/key/vault_options.go:37`; `citius-server/internal/provider/openssl/provider.go:55` |
| Storage proto → domain wrapper → API model | Used, with catalogue exception | Key/version and policy deserialize core store records into domain wrappers. Template registry persists `TemplateInfo` directly. | `citius-server/vault-storage/key/vault_repository.go:203`; `citius-server/vault-storage/policy/vault_repository.go:44`; `citius-server/vault-storage/template/vault_registry.go:54` |
| KMS/struct wrapping; ciphertext-only persistence | Not implemented | Schema has plaintext/ciphertext/wrapping fields; adapter directly marshals current records. No live wrapper or `SealWrap` flag in the server adapter. | `citius-core/proto/store/key.proto:34`; `citius-core/proto/store/key.proto:38`; `citius-server/vault-storage/key/vault_repository.go:169` |
| Per-request factories | Used, incomplete | Handlers store factories, but construction captures startup context and independent locks. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:28`; `citius-server/internal/cmd/server/wire.go:93` |
| Request-specific Vault mount binding | Stub only | Tagged `VaultProviders.Bind` panics; normal server always uses in-memory storage. | `citius-server/internal/app/vault/vault_wiring.go:92`; `citius-server/internal/cmd/server/wire.go:72` |
| Structured domain errors with operation context | Used | Core New/Wrap; transport mapping hides Op and inner causes. No Boundary event error sink. | `citius-core/errors/errors.go:19`; `citius-server/internal/grpc/status/status.go:41` |
| Thin authorized service handlers | Mostly used | Named-resource checks before I/O; list filtering after read; local scope-oneof mapping exists. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:49`; `citius-server/internal/grpc/keymanagement/list_keys.go:71`; `citius-server/internal/grpc/crypto/crypto_handler.go:298` |
| Compile-time service completeness | Different choice | Interface assertions plus `Unimplemented*Server` preserve forward compatibility; unlike Boundary's Unsafe embedding, new inherited RPCs can remain unimplemented. | `citius-server/internal/grpc/keymanagement/key_management_handler.go:28`; `citius-server/internal/grpc/keymanagement/key_management_handler.go:35` |
| Transactions, retry/backoff, optimistic CAS | Not implemented | Key writes use locks and best-effort rollback, not transactions. Policy expected-version read/write is non-atomic. | `citius-server/vault-storage/key/vault_repository.go:338`; `citius-server/vault-storage/key/vault_repository.go:464`; `citius-server/internal/grpc/policy/crypto_policy_handler.go:109` |
| DB-managed timestamps / GORM | Not implemented in server | Adapter sets timestamps in Go. `@gotags` comments are not a working ORM or tag-injection generator. | `citius-server/vault-storage/key/vault_repository.go:249`; `citius-core/proto/store/key.proto:38`; `citius-server/proto/buf.gen.yaml:3` |
| Field masking / MaskManager | Not implemented | Policy update replaces the whole JSON document. No general API-to-store field mask layer. | `citius-server/internal/grpc/policy/crypto_policy_handler.go:109` |
| Oplog tickets, classified events and audit sinks | Not implemented | Main installs auth/TLS and handlers, not an audit event pipeline; ordinary logs and response metadata are not a durable audit trail. | `citius-server/internal/cmd/server/main/main.go:93`; `citius-server/internal/cmd/server/main/main.go:104`; `citius-server/Boundary-Patterns/Boundary (HashiCorp)/Overview design patterns.md:31` |

## Storage layout

| Adapter | Views / record shape | Important behavior |
|---|---|---|
| Key | `key/`, `key_version/`, `key_name_to_id/`; core `Key`/`KeyVersion` | Create writes name index, root and initial version; AddVersion writes version then parent; cleanup is best effort. |
| Policy | `policy/`; core `StoredPolicy` | Whole-record overwrite; per-repository lock, no CAS parameter at storage boundary. |
| Provider | `provider_instance/`; core `StoredProviderInstance` | Adapter exists but default instance CRUD is not wired to it. |
| Template | `template/`; API `TemplateInfo` | Shared after startup; Get deserializes a copy; List suppresses storage/decode errors. |

Evidence: `citius-server/vault-storage/key/vault_repository.go:18`,
`citius-server/vault-storage/policy/vault_repository.go:24`,
`citius-server/vault-storage/provider/vault_repository.go:24`,
`citius-server/vault-storage/template/vault_registry.go:29`,
`citius-server/vault-storage/template/vault_registry.go:88`,
`citius-server/internal/cmd/server/wire.go:280`.

## Public embedding and design-document precedence

`embed.New` returns direct handlers typed as generated service interfaces.
There is no socket, in-process gRPC channel or automatic network interceptor
chain. It always uses the default ephemeral wiring and requires OpenSSL even
when a small service subset is selected. Its public values do not expose an
`internal` type. Evidence: `citius-server/embed/embed.go:25`,
`citius-server/embed/embed.go:60`, `citius-server/embed/embed.go:85`.

Prefer current code and the execution decisions over historical architecture:

- Core store ownership was revised in
  `citius-server/docs/design-2026/MODULE_TOPOLOGY_EXECUTION_PLAN.md:298`.
  The old “store stays in server” statement at
  `citius-server/docs/design-2026/CODE_SHARING_MODULE_TOPOLOGY.md:151` is obsolete.
- Direct calls replaced the old channel design at
  `citius-server/docs/design-2026/MODULE_TOPOLOGY_EXECUTION_PLAN.md:352`.
- `citius-server/docs/DEPLOYMENT_MODES_DESIGN.md:3` is explicitly superseded;
  `citius-server/docs/PROVIDER_KEYSTORE_ARCHITECTURE.md:3` is a design discussion.
- `citius-server/docs/design-2026/DOMAIN_PORT_INTERFACE_REVISION.md:30` gives
  requirements for **new** remotable ports, not proof that every current port
  has errors, pagination, transaction semantics or a remote implementation.

Unfixed disagreements are recorded in `findings.md`.