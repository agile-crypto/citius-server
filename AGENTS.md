# AGENTS.md

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). Written from main @ 5caa37a and its code graph. -->

- **Purpose:** the Citius server (`github.com/agile-crypto/citius-server`): gRPC handlers, a REST/JSON gateway, provider backends (software, OpenSSL) and wiring around `citius-core`. Clients such as `citius-go-sdk` call it. It is an early reference implementation with in-memory storage (`README.md:10-15`, `internal/cmd/server/wire.go:70`).
- **Layout:**
  - `internal/grpc/<service>/` - thin handlers, one package per service; `keyestablishment/` and `streaming/` embed the `Unimplemented...Server` stubs. `internal/grpc/status/` maps domain errors to gRPC codes; `authz/` and `paging/` are shared helpers.
  - `internal/rest/` - the REST/JSON gateway (grpc-gateway). It calls the gRPC services over an in-process connection, never the handlers directly (`internal/rest/rest.go:1-9`).
  - `internal/cmd/server/` - wiring (`wire.go`, `deployment.go`, `testable.go`); `main/` - flags, TLS, the gRPC and HTTP listeners, the health probe.
  - `internal/provider/{software,openssl,loopback}/` - provider backends; `openssl` uses `ossl-go` (cgo). `loopback` is a test fixture.
  - `internal/auth/` - auth config and permissions on top of `zitadel-grpc-auth`; `internal/app/` - startup checks (`validate.go`); `internal/integration/` - end-to-end tests of core orchestrators with real providers.
  - `vault-storage/` - a separate Go module (`github.com/agile-crypto/citius-server/vault-storage`, `vault-storage/go.mod:1`): key, policy, provider and template repositories on Vault `logical.Storage`; its `app/` and `integration/` build only with `-tags vault_plugin`.
  - `embed/` - public in-process facade over the handlers. `bootstrap/zitadel/` - the local Zitadel stack (Docker or Podman) and its setup tools; `setup-auth/` is its own module.
  - `test/smoke/` - smoke tests through the real wiring; `test/integration/auth/` - live Zitadel tests (`//go:build integration && zitadel`).
  - `proto/server/provider/` - source of the provider protos; `proto/api/` - a copy for import resolution only.
- **Build and test:** `.github/workflows/ci.yml` builds OpenSSL 3.5.2 into `/opt/openssl3.5.2`, installs buf, runs `make proto`, then `make ci` with golangci-lint v2.14.0 (`.github/workflows/ci.yml:57-71`). `make ci` (`Makefile:94`) = `lint` (golangci-lint on the root and on `vault-storage/`, `cd proto && buf lint`) + `test-race` (also `bootstrap/zitadel/setup-auth` with `GOWORK=off`, `Makefile:158-161`) + `test-vault` (`-tags vault_plugin`, `Makefile:163-165`) + `smoke`. cgo and OpenSSL 3.5+ are required; the Makefile sets `PKG_CONFIG_PATH` and `CGO_LDFLAGS` from `OPENSSL_PREFIX` and `OPENSSL_LIBDIR` (`Makefile:82-89`). `make hooks` installs a pre-push hook that runs `make ci`. `CONTAINER_ENGINE=podman` works for `make docker-build` and the Zitadel targets (`Makefile:63`).
- **Uses / used by:** uses `citius-api-go` and `citius-core` at untagged pseudo-versions (`7959ff7` and `9faced2`, `go.mod:8-9`), `citius-provider-go` v0.1.0, `ossl-go` v0.1.0 and `zitadel-grpc-auth` v0.1.0 (`go.mod:10-11`, `:45`). `vault-storage` joins through `go.work` and its own `replace` to this module (`vault-storage/go.mod:100`). The provider protos here are published as `citius-provider-go` (`.github/workflows/publish-citius-provider-go.yml`). Called over gRPC by `citius-go-sdk`, `citius-python-sdk`, `citius-ui` and `citius-php`; `citius-ui` also holds it as a submodule for the Zitadel bootstrap; `citius-rust`'s `cargo xtask interop` checks against its software provider.
- **Pitfalls:**
  - Use cases are in `citius-core` `service/key` and `service/crypto`, at the pinned pseudo-version (`go.mod:9`), not core `main`. Read the pinned source: `go list -m -f '{{.Dir}}' github.com/agile-crypto/citius-core`.
  - Handlers stay thin: authorize, reject unconsumed fields (`rejectUnconsumedCreateFields`, `internal/grpc/keymanagement/key_management_handler.go:60`), get an orchestrator from the factory per request (`:64`), convert with core `*FromProto` (`:80`, `:86`), call it. Every error goes through `grpcstatus.ToStatusError` (`internal/grpc/status/status.go:41`); a non-domain error becomes `Internal` "internal error" (`internal/grpc/status/status.go:50-54`).
  - REST adds no rules of its own: a REST route reaches the same interceptors and handlers as gRPC. With auth off, both listeners may bind only loopback or a Unix socket unless `-allow-unauthenticated-remote` is set (`internal/cmd/server/main/listen.go:18-20`).
  - Plain `go build ./...` fails against a distro OpenSSL 3.0 (`.github/workflows/ci.yml:20-25`). Use the make targets, or export the same variables.
  - `golangci-lint run ./...` from the root does not lint `vault-storage/`; `make lint-go` runs it there too (`Makefile:186-194`). Plain `go test ./...` also skips the `vault_plugin` tests; use `make test-vault`.
  - Editing `proto/server/provider/` does not change the build: Go code imports `citius-provider-go`, and `make proto` writes only the ignored `gen/` (`Makefile:210-215`, `.gitignore:31`). Northbound API changes go to the `api` repo.
- **Ask the graph:**
  - `graphify explain "ToStatusError()"` - every handler method that maps errors.
  - `graphify explain "NewTestableServer()"` - the smoke tests that use the real wiring.
  - `graphify query "where is the REST gateway served beside gRPC" --budget 1500`
  - This graph has no `citius-core` nodes, and calls through the factory and orchestrator interfaces (`keys.CreateKey`) do not resolve. Read the pinned core source; the `citius-core` graph is built from core main, not the pinned commit.
  - `graphify-out/` is not in `.gitignore`; never commit it.

