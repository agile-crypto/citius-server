---
name: citius-server-conventions
description: "Use before changing, reviewing or planning citius-server, the Go gRPC server with its provider adapters, wiring and Vault-storage module. It covers layering, API contracts, checks, authorization and key custody."
---

# Citius server conventions

## Scope and evidence

`citius-server` exposes the northbound crypto API and implements software and
OpenSSL provider adapters. Use-case orchestration is in the separate
`citius-core` module, not in this repository's `internal/service` test directory.

This is an early reference implementation, not a production-ready key service.
The default binary and `embed.Core` use ephemeral `logical.InmemStorage`.
Evidence: `citius-server/README.md` (§ Citius Server); `citius-server/internal/cmd/server/wire.go` (`WireFactorySet`).

This skill is checked against the default branch. Its gate is `make ci` (lint,
race tests, smoke), which CI and the tracked pre-push hook run. Main has no
pre-commit hook, diff-check script or handler-import depguard rule; describe
those as proposed, not enforced.
See [checks](./references/checks.md) for the exact scope and its limits.

## Layout map

Paths below are relative to `citius-server`, except the named sibling modules.
“May depend on” describes the intended direction, not a complete allow-list.

| Path | Owns | May depend on |
|---|---|---|
| `internal/cmd/server/` | Composition, factories, service selection, test wiring | Handlers, core ports, adapters, auth |
| `internal/cmd/server/main/` | Flags, TLS, listener, shutdown | Server wiring, auth, gRPC |
| `internal/grpc/{keymanagement,crypto,policy,discovery,provider}/` | Thin northbound handlers | API bindings, core specs/ports, status and paging |
| `internal/grpc/{keyestablishment,streaming}/` | Currently unimplemented service handlers | API bindings, core factories |
| `internal/grpc/status/`, `authz/`, `paging/` | Status mapping, auth adapter, transport paging | Core errors; `authz` alone may import `internal/auth` |
| `internal/app/` | Cross-context startup validation | Core provider/template ports |
| `internal/provider/{software,openssl,loopback}/` | Provider backends; loopback is a test fixture | Core provider port, provider/API bindings, crypto libraries |
| `vault-storage/{key,policy,provider,template}/` | Separate Go module: storage adapters | Core ports/store records, Vault SDK, protobuf |
| `internal/storage/` | Vault `logical.Storage`-derived interface | Vault SDK; adapter/composition use only |
| `embed/` | Public direct-call handler facade | Server composition, generated service interfaces |
| `proto/server/provider/` | Authoritative southbound provider protos | API type imports |
| `proto/api/`, `proto/server/store/`, `gen/` | Stale API import copy, dead store duplicate, ignored generated output | Not authoritative northbound/store definitions |
| `internal/service/`, `test/smoke/`, `test/integration/auth/` | Core-with-provider tests, smoke, opt-in live auth tests | Real wiring/providers or narrow test doubles |
| Siblings `api`, `citius-api-go`, `citius-core`, `citius-provider-go`, `ossl-go` | API source, bindings, domain, provider bindings, native bridge | Dependencies flow from consumers toward lower layers |

Full evidence and the Boundary comparison are in [architecture](./references/architecture.md).

## Before you change code

1. Read `citius-plans/GOLDEN_RULES.md` and this skill. Reuse its `R*` IDs.
2. Check the target repository's revision, diff and untracked files. Preserve
   unrelated work; never assume sibling checkouts are the versions being built.
3. Query the repository graph first, then verify the pointed-to source. Protos
   need direct inspection because graphify does not index them.
4. Read `go.mod` and `go.work` for the pinned API Go, core, provider Go and
   ossl-go versions; only `vault-storage` is replaced locally. The pinned core
   release can predate core `main` (which moved use cases into `service/key/`
   and `service/crypto/`); read the version actually built.
5. For northbound contracts inspect `api/proto`, then compare the pinned generated
   bindings. Never design against the stale `citius-server/proto/api` copy.
6. Identify the factory, core port, adapter and authorization checks affected.
   Keep domain policy, lifecycle and provider selection out of handlers.
7. Read the relevant reference below. Check existing unsupported-field handling,
   output ownership and negative-code tests before adding a successful path.
8. Plan a negative control for each new check and independent crypto interop
   evidence. Do not weaken assertions or edit conformance cases to obtain green.

## Before you commit

Run from the repository root with the Go version from `go.mod`, the golangci-lint
version pinned in `.github/workflows/ci.yml`, Buf, and a working cgo/OpenSSL 3.5+
toolchain. Keep the checked-in `go.work` active for Make's cross-module test
patterns. Override `OPENSSL_PREFIX` for another install. `make help` lists targets.

| Command | Purpose |
|---|---|
| `make hooks` | Once per clone: point `core.hooksPath` at `.githooks` (pre-push runs `make ci`); changes local git config |
| `make proto` | Mirror CI generation; writes ignored `gen/`, not the public API bindings |
| `make ci` | Lint both modules, Buf lint, race tests and smoke |
| `golangci-lint run --build-tags vault_plugin ./internal/app/vault/...` | Required additional check before shipping that tag; default CI never builds it |

Commands and exclusions: `citius-server/Makefile` (targets `ci`, `test-race`, `lint-go`, `hooks`);
`citius-server/.github/workflows/ci.yml`; `citius-server/.githooks/pre-push`.
Do not bypass hooks. Stage explicit paths, never `gen/` or `graphify-out/`.
Generation, hook installation and git state changes are not read-only checks.

## Priority rules

| ID | Rule |
|---|---|
| R1.1 | Dependency consumers import lower layers; core never imports server or adapters. |
| R1.4 | Core `service/` owns cross-domain use cases; server `internal/app` owns startup coordination. |
| R1.5 | Handlers keep factories and narrow ports, never repositories/concrete providers or cached request instances. |
| R1.6 | Reuse core `FromProto`/`ToProto`; do not add server-owned domain conversion rules. |
| R2.1 | Return core domain errors or nil; no `fmt.Errorf` in server library code. |
| R2.4 | Map domain errors only through `internal/grpc/status.ToStatusError`. |
| R2.5 | Expose only the outermost domain message, never operation names or inner causes. |
| R2.8 | Return errors instead of panicking or terminating a library caller. |
| R3.1 | Authorize named resources, reject unsupported input, convert, then invoke the use case. |
| R3.4 | Reject nil factories/checks at construction; disabled auth is an explicit allow closure. |
| R4.3 | Exercise real wiring/providers and each backend's output contract, not just mocks. |
| R4.5 | Preserve assertions; explain verified behavior changes rather than loosening tests. |
| R5.1 | Keep private key payloads out of northbound metadata; clone shared catalogue responses. |
| SRV-1 | Author northbound API in `api/proto`, provider protocol here, canonical store in core. |
| SRV-4 | FIPS activation is not proof of CMVP certification; make only evidenced security claims. |

See [RULES.md](./RULES.md) and the [full rule catalogue](./references/rules.md)
for enforcement levels, exceptions and additional security/commit rules.


## References

- [Architecture and Boundary pattern validation](./references/architecture.md)
- [Full rules and evidence](./references/rules.md)
- [Contracts, versioning and supported surfaces](./references/contracts.md)
- [CI, hooks, linters and verification limits](./references/checks.md)
- [Authorization, key custody, FIPS and audit](./references/security.md)
- [Unfixed deviations and stale documents](./references/findings.md)
