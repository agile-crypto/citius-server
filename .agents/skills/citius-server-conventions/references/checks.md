# Checks, CI and verification limits

## Scope and prerequisites

This file describes the default branch. Tracked guardrails there are
`Makefile`, `.golangci.yml`, `.github/workflows/ci.yml` and `.githooks/pre-push`.
There is no `.githooks/pre-commit`, no `scripts/golden_rules_diff.py` and no
`lint-diff` target; check with `git ls-files .githooks scripts` and `make help`.
A check that exists only in a local working tree or on a feature branch is
proposed, not enforced.

Use the Go version from `go.mod`, cgo and OpenSSL 3.5+ for the normal wiring.
Default OpenSSL construction fails without cgo; that is intentional rather
than a successful software-only server configuration. Go module dependencies
are pinned; the checked-in `go.work` includes server and `vault-storage` only.
Evidence: `citius-server/go.mod`; `citius-server/go.work`;
`citius-server/Makefile` (target `help`); `citius-server/internal/cmd/server/wire.go` (`buildProviderRegistry`).
Local cgo checks require matching include/library paths, pkg-config and
runtime rpath settings.

## CI and local commands

Run these from `citius-server` with its `go.work` active. Make exports
pkg-config and rpath settings from `OPENSSL_PREFIX` (default in the Makefile).

| Command / target | Behavior | Evidence |
|---|---|---|
| `make hooks` | Sets local `core.hooksPath` to `.githooks`; once per clone. | `citius-server/Makefile` (target `hooks`) |
| `make proto` | `cd proto && buf generate --path server`; generates ignored provider and duplicate-store output, not northbound Go. | `citius-server/Makefile` (target `proto`) |
| `make ci` | `_hooks-check`, `lint`, `test-race`, `smoke`. Missing installed hooks only warn. | `citius-server/Makefile` (targets `ci`, `_hooks-check`) |
| `make lint-go` | `golangci-lint run ./...`, then `cd vault-storage && golangci-lint run ./...`. Root recursion does not cross nested modules. | `citius-server/Makefile` (target `lint-go`) |
| `make lint-proto` | `cd proto && buf lint`; **no** Buf breaking command, although the Makefile header comment says so. | `citius-server/Makefile` (target `lint-proto`) |
| `make test-race` | Race tests over `./internal/...`, `./vault-storage/...` and `./bootstrap/zitadel/interactive-login`, then `setup-auth` as its own module with `GOWORK=off`. | `citius-server/Makefile` (target `test-race`) |
| `make smoke` | `go test ./test/smoke/... -v -count=1`. | `citius-server/Makefile` (target `smoke`) |
| `make test` | Same module/package scopes as `test-race`, without `-race`. | `citius-server/Makefile` (target `test`) |
| `make vet` | `go vet` over the same scopes as `test`, except `setup-auth`. Not part of `make ci`. | `citius-server/Makefile` (target `vet`) |
| `make fmt` | `gofmt -w .` and `goimports -w .`; writes source. This is not a formatter-diff CI gate. | `citius-server/Makefile` (target `fmt`) |
| `golangci-lint run --build-tags vault_plugin ./internal/app/vault/...` | Additional tagged check; no Make target or CI step runs it. | `citius-server/internal/app/vault/vault_wiring.go` (`VaultProviders.Bind`) |
| `make test-integration-auth-e2e` | Opt-in actual-server/Zitadel acceptance tests; external stack and TLS required. | `citius-server/test/integration/auth/README.md` (§ Prerequisites) |
| `make test-integration-auth-human-e2e` | Opt-in hosted-login persona tokens and acceptance matrix. | `citius-server/test/integration/auth/README.md` (§ Prerequisites) |

Generation, formatting, hook installation, auth bootstrap and publishing write
state; do not run them as read-only checks. `make -n ci` inspects the current
recipes without executing them.

### GitHub CI

The workflow runs on main pushes and PRs on Ubuntu. It builds OpenSSL (cached),
obtains Go from `go.mod`, installs Buf, runs `make proto`, installs the
golangci-lint version pinned in the workflow, then runs `make ci`. It checks
out with the default shallow fetch.
Evidence: `citius-server/.github/workflows/ci.yml` (`jobs.ci.steps`).

OpenSSL is built shared for Linux x86-64 with `lib64`, from a source tarball
verified against a SHA-256 in the workflow. The Configure command does not
enable a mandatory FIPS test deployment.
Evidence: `citius-server/.github/workflows/ci.yml` (`ci.steps["Build OpenSSL 3.5.2"].run`).

## Enabled linters

`.golangci.yml` is version 2, with `default: none` and readonly module downloads.
Only the linters listed under `linters.enable` run; read the file for the
current list and thresholds rather than relying on this summary.
Evidence: `citius-server/.golangci.yml` (`run.modules-download-mode`, `linters.enable`).

| Linter | Relevant setting / interpretation |
|---|---|
| `cyclop` | Maximum cyclomatic complexity from `settings.cyclop`. |
| `depguard` | One rule below; no server handler-import fence and no core-leaf/sibling fences. |
| `errcheck` | Unchecked errors; excluded in tests. |
| `errorlint` | Error-wrapping/comparison checks; not proof of domain-error semantics. |
| `exhaustive` | `default-signifies-exhaustive: true`; a default branch satisfies this check. |
| `forbidigo` | Four patterns below, with type analysis. |
| `gocognit` | Cognitive complexity threshold from `settings.gocognit`. |
| `gosec` | Security heuristics, excluded in tests; not a crypto audit. |
| `govet` | Enable all, except `fieldalignment`. |
| `ineffassign` | Ineffectual assignments. |
| `misspell` | Spelling checks. |
| `nilerr` | Suspicious nil-error returns. |
| `revive` | Export docs, variable/receiver naming, deep-exit, dot-imports, alias naming and filename format. |
| `staticcheck` | Static correctness analysis. |
| `unused` | Unused code checks within the selected build. |

Revive alias regex is `^[a-z][a-z0-9]*$`; filename regex is
`^[_a-z][_a-z0-9]*\.go$`. Examples follow `engerr`, `messagespb` and snake_case.
Evidence: `citius-server/.golangci.yml` (`linters.settings.revive.rules`).

### depguard

| Name | File scope | Denied import prefixes |
|---|---|---|
| `no-test-deps-in-prod` | All non-test Go; lax list mode | `github.com/stretchr/testify`. |

Evidence: `citius-server/.golangci.yml` (`linters.settings.depguard.rules`).
Nothing mechanically stops a handler importing a repository, storage, a
concrete provider, Vault or ossl-go; R1.5 is review. A `grpc-handlers-thin`
rule is described in `citius-plans/GOLDEN_RULES.md` (§ 7. Mechanical checks)
but is not on main; treat it as proposed. Core's own leaf/sibling rules live in
`citius-core/.golangci.yml` and run in that repository only.

### forbidigo rules and exceptions

| Pattern | Rule / reason |
|---|---|
| `^fmt\.Print.*$` | Structured logging, R6.4. |
| `^fmt\.Errorf$` | Core New/Wrap, R2.1. |
| `^os\.Exit$` | Error returns from libraries, R2.8. |
| `^log\.(Fatal\|Panic).*$` | No fatal/panic library logging, R2.8. |

Evidence: `citius-server/.golangci.yml` (`linters.settings.forbidigo.forbid`).
There is no `panic` pattern and no grpc `status` constructor pattern on main,
so R2.8's panic ban and R2.4's single mapper are test/review rules.

All forbidigo rules are exempt in `internal/cmd/server/main/` and
`bootstrap/zitadel/interactive-login/`. Test files exempt cyclop, errcheck,
forbidigo and gosec. Generated-code detection is lax. Exclusion presets are
comments, common-false-positives, legacy and std-error-handling; excluded paths
are `gen`, `vendor`, `third_party$`, `builtin$`, `examples$`.
Evidence: `citius-server/.golangci.yml` (`linters.exclusions.rules`, `linters.exclusions.presets`, `linters.exclusions.paths`).

`gofmt`/`goimports` are configured as formatters with matching generated/path
exclusions, but CI runs `golangci-lint run`, not an explicit formatter diff.
`log.Printf` is also not forbidden by the `log.Fatal/Panic` pattern.
Evidence: `citius-server/.golangci.yml` (`formatters.enable`);
`citius-server/internal/cmd/server/wire.go` (`registerFIPSProvider`).

## Buf and generation

| Configuration | Current behavior |
|---|---|
| `proto/buf.yaml` | v1; protovalidate/googleapis dependencies; BASIC lint; FILE breaking declared. |
| Lint exceptions | `IMPORT_USED`, `PACKAGE_DIRECTORY_MATCH`, `PACKAGE_SAME_DIRECTORY`, `PACKAGE_SAME_GO_PACKAGE`; API package intentionally spans directories/Go packages. `google` is excluded from build. |
| `proto/buf.gen.yaml` | Go protobuf and gRPC plugins; grpc-gateway (the only version-pinned plugin); OpenAPI v2 plugin; source-relative Go output to `../gen/go`, merged OpenAPI output to `../gen/openapi`. |
| Pinning limits | Go protobuf, grpc and OpenAPI remote plugins are not version-pinned in this template. Buf tool/action version and image tags are not immutable artifact identities. |
| Tag injection | No GORM/wrapping-tag injector configured. Store `@gotags` comments do not create working wrapping behavior. |
| Breaking gate | No server Make/CI invocation of `buf breaking`; declaring FILE does not run it. |

Evidence: `citius-server/proto/buf.yaml` (`breaking.use`, `lint.use`),
`citius-server/proto/buf.yaml` (`lint.except`),
`citius-server/proto/buf.gen.yaml` (`plugins["buf.build/protocolbuffers/go"]`, `plugins["buf.build/grpc/go"]`),
`citius-server/proto/buf.gen.yaml` (`plugins["buf.build/grpc-ecosystem/gateway:v2.26.0"]`, `plugins["buf.build/grpc-ecosystem/openapiv2"]`),
`citius-server/Makefile` (target `lint-proto`).

The provider publishing workflow lints/generates `server/provider`, assembles
the external generated module, builds it and opens a PR. `provider-v*` tags
trigger publishing; workflow-dispatch defaults to dry-run. Publication outcomes
remain unconfirmed. Evidence:
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`on.push.tags`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`workflow_dispatch.inputs.dry_run`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["buf lint"].run`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["buf generate"].run`),
`citius-server/.github/workflows/publish-citius-provider-go.yml` (`publish.steps["Open PR against citius-provider-go"].run`).

## Hooks

| Hook / check | Semantics and limitations |
|---|---|
| `.githooks/pre-push` | Tracked. Runs `make ci` and blocks the push on failure once `make hooks` is run. |
| Pre-commit / diff checks | None on main. R6.1 (process IDs in comments) and R4.5 (weakened assertions) are review rules here. |
| Local graph-refresh hooks | Developer-local, untracked; not a gate. |

Evidence: `citius-server/.githooks/pre-push`; `citius-server/Makefile` (target `hooks`).
The hook's bypass hint conflicts with R6.6; do not follow it.
`citius-plans/GOLDEN_RULES.md` (§ 7. Mechanical checks) describes a pre-commit
diff script and `lint-diff` gate; they are not on server main.

## Test layout and gaps

| Scope | What it covers / does not cover |
|---|---|
| Adjacent handler/auth/provider tests | Constructor checks, authorization denials, mapping, provider validation and algorithms. |
| `internal/service/*_test.go` | Published core orchestrators exercised with server providers/adapters; not another production core. |
| `test/smoke/crypto` | Direct `NewTestableServer` wiring, policies, metadata, crypto, migration, requirements; not TLS/Zitadel interceptors. |
| `test/smoke/provider` | Constraint validation and reflection over every ProviderOutput arm; explicit NoOutput. |
| `test/smoke/store` | Canonical core store wire round-trips/constraints; fake ciphertext round-trip is not encryption. |
| `vault-storage` | Separate-module adapter tests and production-catalog validation. |
| `embed` | Public direct-call tests exist but are not included in standard `test`/`test-race` Make scopes. Root lint typechecks the package. |
| `test/integration/auth` | Network/Zitadel tests only with `integration` and `zitadel` tags plus bootstrap credentials/TLS. |
| Shared provider contract | Tests software and loopback; OpenSSL is absent from its backend table. OpenSSL has separate interop tests. |
| `vault_plugin` | Default tags exclude it; it holds a `panic` stub that no gate compiles. |

Evidence: `citius-server/internal/cmd/server/testable.go` (`NewTestableServer`),
`citius-server/test/smoke/provider/smoke_test.go` (`TestProviderOutput_algorithmOutputArms`),
`citius-server/test/smoke/store/smoke_test.go` (`TestKeyVersion_fourFields_ciphertext`),
`citius-server/vault-storage/template/catalog_test.go` (`TestLoadStandardCatalog_allEntriesPassConstraintValidation`),
`citius-server/embed/embed_test.go` (`TestNew_CreateKey_Sign_Verify`); `citius-server/Makefile` (target `test-race`),
`citius-server/internal/provider/contract_test.go` (`TestBackends_alwaysSetProviderOutput`),
`citius-server/internal/provider/contract_test.go` (`TestBackends_alwaysSetProviderOutput`),
`citius-server/internal/provider/openssl/sign_digest_test.go` (`TestSignDigest_ECDSA_verifiesWithSoftware`),
`citius-server/test/integration/auth/README.md` (§ Build tags).

## Not verified

- Full `make ci`, race suites, smoke and the tagged `vault_plugin` lint were not
  run against main for this skill. Do not infer green from focused tests.
- Live auth, FIPS deployment, provider publishing, container build and remote
  CI state are unconfirmed.
- No complete production security or audit assessment was done.