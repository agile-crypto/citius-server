# citius-server

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

- **Purpose:** the Citius gRPC server (`github.com/agile-crypto/citius-server`): northbound handlers, provider backends (software, OpenSSL) and wiring around `citius-core`. Clients such as `citius-go-sdk` call it. It is an early reference implementation with in-memory storage (`README.md:10-15`, `internal/cmd/server/wire.go:72`).
- **Layout:**
  - `internal/grpc/<service>/` - thin handlers, one package per service; `keyestablishment/` and `streaming/` are still unimplemented stubs. `internal/grpc/status/` maps domain errors to gRPC codes.
  - `internal/cmd/server/` - wiring (`wire.go`, `deployment.go`, `testable.go`); `main/` - flags, TLS, listener.
  - `internal/provider/{software,openssl,loopback}/` - provider backends; `openssl` uses `ossl-go` (cgo). `loopback` is a test fixture.
  - `internal/auth/` - auth config and permissions on top of `zitadel-grpc-auth`; `internal/app/` - startup checks (`validate.go`).
  - `vault-storage/` - a separate Go module (`github.com/agile-crypto/vault-storage`): key, policy, provider and template repositories on Vault `logical.Storage`.
  - `test/smoke/` - smoke tests through the real wiring; `internal/service/` - only `_test.go` files that test core orchestrators with real providers.
  - `proto/server/provider/` - source of the provider protos; `proto/api/` - a copy for import resolution only; `embed/` - public in-process facade over the handlers.
- **Build and test:** `.github/workflows/ci.yml` builds OpenSSL 3.5.2 into `/opt/openssl3.5.2`, installs buf, runs `make proto`, then `make ci` with golangci-lint v2.14.0. `make ci` (`Makefile:82`) = `lint` (golangci-lint on the root and on `vault-storage/`, `cd proto && buf lint`) + `test-race` + `smoke`. cgo and OpenSSL 3.5+ are required; the Makefile sets `PKG_CONFIG_PATH` and `CGO_LDFLAGS` from `OPENSSL_PREFIX` (`Makefile:75`). `make hooks` installs a pre-push hook that runs `make ci`.
- **Uses / used by:** uses `citius-api-go` v0.3.0, `citius-core` v0.4.2, `citius-provider-go` v0.1.0, `ossl-go` v0.1.0 and `zitadel-grpc-auth` v0.1.0 (`go.mod`). `vault-storage` lives here as a nested module, joined by a `replace` (`go.mod:116`) and `go.work`. The provider protos here are published as `citius-provider-go` (`.github/workflows/publish-citius-provider-go.yml`). Used by `citius-go-sdk` clients over gRPC (no Go import).
- **Pitfalls:**
  - Use cases are in `citius-core` `service/`, pinned at v0.4.2 (`go.mod:9`). Core main has since moved them to `service/key` and `service/crypto`, so read the pinned source: `go list -m -f '{{.Dir}}' github.com/agile-crypto/citius-core`.
  - Handlers stay thin: authorize, reject unused fields, get an orchestrator from the factory per request, convert with core `*FromProto`, call it (`internal/grpc/keymanagement/key_management_handler.go:52-92`). Every error goes through `grpcstatus.ToStatusError` (`internal/grpc/status/status.go:41`); a non-domain error becomes `Internal` "internal error" (`status.go:49-54`).
  - Plain `go build ./...` fails against a distro OpenSSL 3.0 (`.github/workflows/ci.yml:20-25`). Use the make targets, or export the same variables.
  - `golangci-lint run ./...` from the root does not lint `vault-storage/`; `make lint-go` runs it there too (`Makefile:178`).
  - Editing `proto/server/provider/` does not change the build: Go code imports `citius-provider-go`, and `make proto` writes only the ignored `gen/` (`Makefile:199`, `.gitignore:31`). Northbound API changes go to the `api` repo.
- **Ask the graph:**
  - `graphify explain "ToStatusError()"` - every handler method that maps errors.
  - `graphify explain "NewTestableServer()"` - the smoke tests that use the real wiring.
  - This graph has no `citius-core` nodes, and calls through the factory and orchestrator interfaces (`keys.CreateKey`) do not resolve. Read the pinned core source; the `citius-core` graph is built from core main, not v0.4.2.
  - `graphify-out/` is not in `.gitignore`; never commit it.

Hard rules: see the `citius-server-conventions` skill `RULES.md`.

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: The gRPC server: thin handlers, provider backends (software, OpenSSL), wiring and smoke tests.. Uses `citius-api-go`, `citius-core`, `citius-provider-go`, `ossl-go`, `zitadel-grpc-auth`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `add-algorithm`: Steps to add a cryptographic algorithm to Citius behind a template, with provider support, properties, tests and docs. Use when a card asks for a new algorithm or parameter set.
- `agilecrypto-contracts`: Use before planning, changing or reviewing a Citius interface that crosses repositories: public, provider or storage protobufs, generated bindings, SDK and C consumers, gRPC error mapping and golden rules R1–R6.
- `citius-boundary-pattern`: Use before planning, changing or reviewing Citius Go architecture: Boundary-inspired repositories, domain wrappers, functional options, errors, factories and thin handlers. Distinguish implemented patterns, documented differences and unexplained deviations.
- `citius-core-domain-model`: Use when planning, designing or reviewing Citius features that mention Scope, Primitive, Template, Policy, Key, KeyVersion, Provider, properties, custody or transfer. Gives the core's terms, aggregate ownership and invariants with source evidence.
- `citius-flow-authoring`: Use when drawing, refreshing or checking a Citius RPC flow page, an archify sequence diagram in citius-plans/flows/ or a change's after/before page whose every arrow is pinned to the code it describes.
- `citius-go-conventions`: Use before changing or reviewing handwritten Go across citius-core, citius-server, citius-go-sdk and ossl-go: context, errors, slog, naming, tests, concurrency, generics, formatting and module boundaries. Says where each rule is enforced and which low-level exceptions are deliberate.
- `citius-proto-sync`: Synchronize Citius protobuf contracts, generated Go/Python binding releases and consumers after a public API, provider or storage proto change. Use to review generation, publishing order, import paths, compatibility and source/output drift.
- `citius-server-conventions`: Use before changing, reviewing or planning citius-server, the Go gRPC server with its provider adapters, wiring and Vault-storage module. It covers layering, API contracts, checks, authorization and key custody.
- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
- `intent-api-design`: Review Citius RPC, message, domain and SDK changes against the intent-based API: scopes, typed parameters, templates, properties, policy and metadata. Use before planning or reviewing public cryptographic contracts and their consumers.

## Rules

Hard rules for this repo. Each skill's `references/` folder holds the evidence and the exceptions.

### Citius server hard rules

Read `.agents/skills/citius-server-conventions/SKILL.md` before changing, reviewing or planning this repository. Evidence and exceptions are in `.agents/skills/citius-server-conventions/references/rules.md` and `references/checks.md` under that installed skill directory.
`lint` means `.golangci.yml` as run by `make ci`; `hook` is the tracked pre-push hook, which runs `make ci`. `review` means no automatic guarantee. Tests/main and the interactive-login program have documented lint exceptions.

| ID | Rule | Enforced |
|---|---|---|
| R1.1 | Consumers import lower layers; core must not import server, Vault, OpenSSL or auth adapters. | review here; core lint separately |
| R1.4 | Core `service/` owns use cases; server `internal/app` owns cross-context startup checks. | review |
| R1.5 | Handlers use per-request factories and narrow core ports, not repositories, storage or concrete providers. Never cache factory results across requests. | review |
| R1.6 | Use core `FromProto`/`ToProto`; do not add server-owned domain conversion rules. | review |
| R1.9 | New remote ports need serializable explicit parameters, safe zero values, context first, error last and bounded lists; no functional options across transport. | review |
| R1.10 | Do not stage `gen/` or `graphify-out/`; regenerate bindings from their authoritative sources. | review |
| R2.1 | Return core domain errors from service/handler boundaries; no `fmt.Errorf` in server library code. | lint |
| R2.2 | Declare an operation name and use core `errors.New`/`Wrap`; inspect codes with `IsXxx`/`As`, not strings. | review; errorlint partial |
| R2.4 | Use `internal/grpc/status.ToStatusError` for domain errors; construct gRPC statuses only in that mapping package. | test; review |
| R2.5 | Send only the outermost domain message. Never expose inner causes or operation names. | test; review |
| R2.6 | Log unexpected non-domain errors and return `Internal` with `internal error`. | test; review |
| R2.8 | No panic, process exit or fatal/panic logging in library code. | lint (`os.Exit`, `log.Fatal`/`log.Panic`; not `panic`); review |
| R3.1 | Authorize named resources, reject unsupported fields, convert with core, then invoke the use case. | review |
| R3.2 | Reject fields that nothing consumes; never silently accept unsupported intent or scheduling. | test; review |
| R3.4 | Reject nil factories and authorization checks; disabled auth requires an explicit allow closure. | test; review |
| R3.5 | Validate advertised provider capabilities against the template catalogue at startup. | test; review |
| R4.1 | Keep testify test-only; use table cases and `t.Run` for behavior variants. | lint imports; review style |
| R4.3 | Test real wiring and real providers; cover every backend's successful `ProviderOutput` contract. | test; review coverage |
| R4.4 | Prove each new check with a failing negative control and restore the original bytes. | review |
| R4.5 | Do not weaken assertions or edit conformance cases to obtain green. Trace and explain changed expectations. | review |
| R4.6 | Crypto changes require independent vectors or cross-provider verification, not only self round-trips. | test; review |
| R5.1 | Keep private provider payloads out of northbound metadata and clone shared catalogue responses. | test; review |
| R5.4 | Enforce injected per-resource checks as well as network method permissions; missing claims deny when auth is enabled. | test; review |
| R5.5 | Never log key bytes, PINs, bearer tokens or introspection credentials. | review |
| R6.1 | Comments explain behavior and reasons, not plan/ticket/finding IDs or implementation phases. | review |
| R6.2 | Request context comes first; use construction-local options, not transport options. | review |
| R6.3 | Assert generated server/port interfaces and document request/response mappings. | compile/test; review |
| R6.4 | Use structured `log/slog`; no `fmt.Print*` in library code. | lint printing; review logging |
| R6.5 | Use lowercase import aliases, snake_case Go filenames and documented exports. | lint |
| R6.6 | Run the CI gate, stage explicit paths, never bypass hooks or amend, and push only when asked. | pre-push hook; review |
| SRV-1 | Northbound source is `api/proto`; provider source is `proto/server/provider`; canonical store is in `citius-core`, not the server duplicates. | review |
| SRV-2 | Do not claim encrypted or durable storage from `logical.InmemStorage`, protobuf tags or Vault SDK imports. | review |
| SRV-3 | Coordinate compound writes across request factories and test conflicts/partial failures; do not claim transactions or CAS without implementation. | review |
| SRV-4 | FIPS activation is not certification evidence. Do not fabricate validated-module properties. | review |
| SRV-5 | Validate provider protobuf requests before dispatch and reuse the compiled validator. | test; review |
| SRV-7 | Public `embed` exports stable value/API types and direct handlers, never `internal` implementation types. | compile/test; review |
| SRV-8 | Check every shipping build tag explicitly; default CI does not validate `vault_plugin`. | extra lint; review |

### Citius Boundary rules

Scope: handwritten Go in core/server; applicable consumer and lifetime rules in SDK/ossl-go. Do not impose server repositories or domain errors on the OpenSSL wrapper.
Evidence and exceptions: `.agents/skills/citius-boundary-pattern/references/patterns.md`; unresolved deviations: `.agents/skills/citius-boundary-pattern/references/findings.md`.

| ID | Rule | Enforced |
|---|---|---|
| R1.1–R1.3 | Core never imports server/Vault/OpenSSL/Zitadel adapters; preserve vocabulary/error leaves and sibling isolation. | lint (core depguard: leaves, siblings); adapters: review |
| R1.4 | Put cross-context use cases in core `service/`; composition in server wiring. | review |
| R1.5 | Handlers use narrow per-request factories, not storage/providers; never cache returned request objects. | review |
| R1.8 | Depend on the narrowest port. Read-only repositories can still expose key material. | review |
| R1.9 | New remotable ports use ctx, errors, explicit semantics and pagination, not functional options; raw key write repositories stay local. | review |
| R6.2 | Resolve functional-option defaults in their owning domain; pass ctx first in request APIs. | review |
| R1.6/R5.1 | Core owns proto/domain mappings; key-management responses contain metadata/public halves, and returned catalogue messages are cloned. | review |
| R2.1–R2.4 | Core/server services use domain errors with op and one gRPC mapper; entity validators may return ordinary errors for wrapping. | lint (forbidigo `fmt.Errorf`, partial); review |
| R2.5–R2.6 | A1 exposes only outer domain message; A2 logs direct unexpected errors and returns Internal `internal error`. Never expose inner causes. | review |
| R3.1–R3.4 | Authorize before protected access; reject unsupported fields; service re-validates; required dependencies and auth callbacks are nonnil. | review |
| BP-1 | Prove aggregate atomicity, shared locks, concurrent safety and compensation; local locking is not crash/remote transaction safety. | test; review |
| BP-2 | Prove actual wrapping before claiming encrypted persistence. Tag comments and ciphertext fields alone provide no encryption. | review |
| BP-3 | Deferred event/scheduler/oplog/Vault-plugin designs are not implemented capabilities; gate them before exposure. | review |
| R2.8/R4.1–R4.6 | Do not ship panic stubs; use scenario table tests, exact errors, negative controls, real wiring and independent crypto vectors. | lint (os.Exit/log.Fatal, deep-exit; bare panic: review); test; review |
| R1.10/R6.6 | Keep generation ownership: commit canonical generated repos/core store, not incidental build output or graphify; explicit staging, no bypass/amend, push only when asked. | hook (core/server); review |

More rules: `.agents/skills/add-algorithm/RULES.md`, `.agents/skills/agilecrypto-contracts/RULES.md`, `.agents/skills/citius-core-domain-model/RULES.md`, `.agents/skills/citius-flow-authoring/RULES.md`, `.agents/skills/citius-go-conventions/RULES.md`.
<!-- /factory-console:skills -->
