# Checks, CI and verification limits

## Snapshot and prerequisites

Reviewed `HEAD`: `7df13bd`. The working tree already modifies `Makefile`,
`.golangci.yml`, `.github/workflows/ci.yml`, `bootstrap/zitadel/bootstrap.sh`
and `go.work.sum`. `.githooks/pre-commit` and `scripts/golden_rules_diff.py`
are untracked. The new thin-handler/status/panic rules, diff target and full
checkout-history/base workflow changes are therefore **local configuration**,
not confirmed remote enforcement at that SHA. This was verified with read-only
git status, diff and tracked-file queries.

Use Go 1.26, cgo and OpenSSL 3.5+ for the normal wiring. Default OpenSSL
construction fails without cgo; that is intentional rather than a successful
software-only server configuration. Go module dependencies are pinned; the
checked-in `go.work` includes server and `vault-storage` only.
Evidence: `citius-server/go.mod:3`, `citius-server/go.work:3`,
`citius-server/Makefile:76`, `citius-server/internal/cmd/server/wire.go:168`.

The observed baseline used Go 1.26.0, golangci-lint 2.14.0 and Buf
1.73.0. Local cgo checks require matching include/library paths, pkg-config
and runtime rpath settings.

## CI and exact local commands

Run these from `citius-server` with its `go.work` active. `BASE` should be the
actual PR base; `origin/main` is the Make default. Make exports pkg-config and
rpath settings from `OPENSSL_PREFIX` (default `/opt/openssl3.5.2`).

| Command / target | Exact behavior | Evidence |
|---|---|---|
| `make hooks` | Sets local `core.hooksPath` to `.githooks`; once per clone. | `citius-server/Makefile:230` |
| `make proto` | `cd proto && buf generate --path server`; generates ignored provider and duplicate-store output, not northbound Go. | `citius-server/Makefile:201` |
| `make ci BASE=origin/main` | `_hooks-check`, `lint`, `test-race`, `smoke`. Missing installed hooks only warn. | `citius-server/Makefile:83`; `citius-server/Makefile:86` |
| `make lint-go` | `golangci-lint run ./...`, then `cd vault-storage && golangci-lint run ./...`. Root recursion does not cross nested modules. | `citius-server/Makefile:171` |
| `make lint-proto` | `cd proto && buf lint`; **no** Buf breaking command. | `citius-server/Makefile:181` |
| `make lint-diff BASE=origin/main` | `python3 scripts/golden_rules_diff.py $(BASE)`; committed base-to-HEAD diff only. | `citius-server/Makefile:187`; `citius-server/Makefile:188` |
| `python3 scripts/golden_rules_diff.py --staged` | Proposed commit diff, matching pre-commit. | `citius-server/.githooks/pre-commit:12` |
| `make test-race` | `go test ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login -race -count=1`; then `cd bootstrap/zitadel/setup-auth && GOWORK=off go test ./... -race -count=1`. | `citius-server/Makefile:147` |
| `make smoke` | `go test ./test/smoke/... -v -count=1`. | `citius-server/Makefile:160` |
| `make test` | Same module/package scopes as `test-race`, without `-race`. | `citius-server/Makefile:143` |
| `make vet` | `go vet ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login`. | `citius-server/Makefile:166` |
| `make fmt` | `gofmt -w .` and `goimports -w .`; writes source. This is not an explicit formatter-diff CI gate. | `citius-server/Makefile:194` |
| `golangci-lint run --build-tags vault_plugin ./internal/app/vault/...` | Confirmed additional tagged check; currently reports eight issues. | `citius-server/internal/app/vault/vault_wiring.go:1`; `citius-server/internal/app/vault/vault_wiring.go:92` |
| `make test-integration-auth-e2e` | Opt-in actual-server/Zitadel acceptance tests; external stack and TLS required. | `citius-server/test/integration/auth/README.md:17`; `citius-server/test/integration/auth/README.md:21` |
| `make test-integration-auth-human-e2e` | Opt-in hosted-login persona tokens and acceptance matrix. | `citius-server/test/integration/auth/README.md:27`; `citius-server/test/integration/auth/README.md:28` |

Generation, formatting, hook installation, auth bootstrap and publishing write
state; do not run them as read-only checks. `make -n ci BASE=origin/main`
inspects the current recipes without executing them.

### GitHub CI

The inspected workflow runs on main pushes/PRs on Ubuntu. It obtains Go from
`go.mod`, installs Buf, runs `make proto`, installs golangci-lint **v2.14.0**,
then runs `make ci BASE=origin/${{ github.base_ref || 'main' }}`. The local
workflow modification adds `fetch-depth: 0` for the diff gate.
Evidence: `citius-server/.github/workflows/ci.yml:21`,
`citius-server/.github/workflows/ci.yml:51`,
`citius-server/.github/workflows/ci.yml:60`,
`citius-server/.github/workflows/ci.yml:68`,
`citius-server/.github/workflows/ci.yml:74`.

OpenSSL 3.5.2 is built shared for Linux x86-64 with `lib64`. Its source tarball
is verified against SHA-256
`c53a47e5e441c930c3928cf7bf6fb00e5d129b630e0aa873b08258656e7345ec`.
The Configure command does not enable a mandatory FIPS test deployment.
Evidence: `citius-server/.github/workflows/ci.yml:40`,
`citius-server/.github/workflows/ci.yml:41`,
`citius-server/.github/workflows/ci.yml:44`.

## Every enabled linter

`.golangci.yml` is version 2, with `default: none` and readonly module downloads.
Only the following fifteen linters are enabled.
Evidence: `citius-server/.golangci.yml:3`, `citius-server/.golangci.yml:6`.

| Linter | Relevant setting / interpretation |
|---|---|
| `cyclop` | Maximum cyclomatic complexity 15. |
| `depguard` | Two rules below; no active server core-leaf/sibling fences. |
| `errcheck` | Unchecked errors; excluded in tests. |
| `errorlint` | Error-wrapping/comparison checks; not proof of domain-error semantics. |
| `exhaustive` | `default-signifies-exhaustive: true`; a default branch satisfies this check. |
| `forbidigo` | Six patterns below, with type analysis. |
| `gocognit` | Cognitive complexity threshold 20. |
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
Evidence: `citius-server/.golangci.yml:97`.

### Every depguard rule

| Name | File scope | Denied import prefixes |
|---|---|---|
| `grpc-handlers-thin` | `**/internal/grpc/**`, excluding `$test`; lax list mode | `github.com/agile-crypto/citius-core/key`; `github.com/agile-crypto/citius-core/store`; `github.com/agile-crypto/citius-server/internal/storage`; `github.com/agile-crypto/citius-server/internal/db`; `github.com/agile-crypto/citius-server/internal/provider`; `github.com/agile-crypto/citius-server/internal/app`; `github.com/hashicorp/vault`; `github.com/agile-crypto/ossl-go`. |
| `no-test-deps-in-prod` | All non-test Go; lax list mode | `github.com/stretchr/testify`. |

Evidence: `citius-server/.golangci.yml:37`, `citius-server/.golangci.yml:63`.
The core provider catalogue port and `citius-provider-go/gen/provider` are
deliberately allowed. The fence does not detect cached factory results, wrong
context arguments, conversion placement or every cross-layer dependency.

### Every forbidigo rule and exception

Type analysis is enabled, so aliased grpc status constructors are checked by
their package identity. Evidence: `citius-server/.golangci.yml:73`.

| Pattern | Rule / reason |
|---|---|
| `^fmt\.Print.*$` | Structured logging, R6.4. |
| `^fmt\.Errorf$` | Core New/Wrap, R2.1. |
| `^os\.Exit$` | Error returns from libraries, R2.8. |
| `^log\.(Fatal\|Panic).*$` | No fatal/panic library logging, R2.8. |
| `^status\.(Error\|Errorf\|New\|Newf)$`, package `^google\.golang\.org/grpc/status$` | One mapper, R2.4. |
| `^panic$` | Error returns rather than panic, R2.8. |

Evidence: `citius-server/.golangci.yml:75`, `citius-server/.golangci.yml:77`,
`citius-server/.golangci.yml:79`, `citius-server/.golangci.yml:81`,
`citius-server/.golangci.yml:83`, `citius-server/.golangci.yml:86`.

All forbidigo rules are exempt in `internal/cmd/server/main/` and
`bootstrap/zitadel/interactive-login/`. Only the grpc status-constructor text
is exempt in `internal/grpc/status/`. Test files exempt cyclop, errcheck,
forbidigo and gosec. Generated-code detection is lax. Exclusion presets are
comments, common-false-positives, legacy and std-error-handling; excluded paths
are `gen`, `vendor`, `third_party$`, `builtin$`, `examples$`.
Evidence: `citius-server/.golangci.yml:108`, `citius-server/.golangci.yml:117`,
`citius-server/.golangci.yml:120`, `citius-server/.golangci.yml:124`,
`citius-server/.golangci.yml:131`.

`gofmt`/`goimports` are configured as formatters with matching generated/path
exclusions, but CI runs `golangci-lint run`, not an explicit formatter diff.
`log.Printf` is also not forbidden by the `log.Fatal/Panic` pattern.
Evidence: `citius-server/.golangci.yml:138`,
`citius-server/internal/cmd/server/wire.go:214`.

## Buf and generation

| Configuration | Current behavior |
|---|---|
| `proto/buf.yaml` | v1; protovalidate/googleapis dependencies; BASIC lint; FILE breaking declared. |
| Lint exceptions | `IMPORT_USED`, `PACKAGE_DIRECTORY_MATCH`, `PACKAGE_SAME_DIRECTORY`, `PACKAGE_SAME_GO_PACKAGE`; API package intentionally spans directories/Go packages. `google` is excluded from build. |
| `proto/buf.gen.yaml` | Go protobuf and gRPC plugins; gateway pinned `v2.26.0`; OpenAPI v2 plugin; source-relative Go output to `../gen/go`, merged OpenAPI output to `../gen/openapi`. |
| Pinning limits | Go protobuf, grpc and OpenAPI remote plugins are not version-pinned in this template. Buf tool/action version and image tags are not immutable artifact identities. |
| Tag injection | No GORM/wrapping-tag injector configured. Store `@gotags` comments do not create working wrapping behavior. |
| Breaking gate | No server Make/CI invocation of `buf breaking`; declaring FILE does not run it. |

Evidence: `citius-server/proto/buf.yaml:7`, `citius-server/proto/buf.yaml:10`,
`citius-server/proto/buf.yaml:13`, `citius-server/proto/buf.yaml:19`,
`citius-server/proto/buf.gen.yaml:3`, `citius-server/proto/buf.gen.yaml:7`,
`citius-server/proto/buf.gen.yaml:11`, `citius-server/proto/buf.gen.yaml:16`,
`citius-server/Makefile:181`.

The provider publishing workflow lints/generates `server/provider`, assembles
the external generated module, builds it and opens a PR. `provider-v*` tags
trigger publishing; workflow-dispatch defaults to dry-run. Publication outcomes
remain unconfirmed. Evidence:
`citius-server/.github/workflows/publish-citius-provider-go.yml:17`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:20`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:43`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:47`,
`citius-server/.github/workflows/publish-citius-provider-go.yml:119`.

## Hooks and diff-only checks

| Hook / check | Semantics and limitations |
|---|---|
| `.githooks/pre-commit` | Runs the Python diff script against staged changes; currently untracked. |
| `.githooks/pre-push` | Runs `make ci` and blocks failure; tracked and configured locally. |
| Post-checkout/commit/merge | Developer-local absolute graph refresh script, background process, `GRAPHIFY_SKIP_HOOK` bypass; not a portable CI gate. |
| R6.1 diff check | Added comment lines in non-test Go reject matching process IDs and “Phase n”; generated paths and test comments excluded. Not a whole-history cleanup. |
| R4.5 diff check | Removed/rewritten assertion lines in existing test files are warnings only; no automatic conformance weakening gate. |
| Base selection | Missing/unresolvable base returns a successful skip. Base mode checks `<base>...HEAD`, not unstaged changes. Staged mode is separate. |

Evidence: `citius-server/.githooks/pre-commit:12`,
`citius-server/.githooks/pre-push:14`, `citius-server/.githooks/post-commit:4`,
`citius-server/scripts/golden_rules_diff.py:23`,
`citius-server/scripts/golden_rules_diff.py:24`,
`citius-server/scripts/golden_rules_diff.py:70`,
`citius-server/scripts/golden_rules_diff.py:73`,
`citius-server/scripts/golden_rules_diff.py:75`,
`citius-server/scripts/golden_rules_diff.py:99`.

The process-ID regex covers the script's named prefixes and phase text, not
arbitrary prose identifiers. It only decides comment context from added Go
lines. The assertion detector recognizes require/assert calls, testing failure
calls and `status.Code`; it does not prove whether a changed expectation was
justified. Hook bypass suggestions conflict with R6.6; do not follow them.
Evidence: `citius-server/.githooks/pre-commit:9`,
`citius-server/.githooks/pre-push:17`, `citius-plans/GOLDEN_RULES.md:81`.

## Test layout and gaps

| Scope | What it covers / does not cover |
|---|---|
| Adjacent handler/auth/provider tests | Constructor checks, authorization denials, mapping, provider validation and algorithms. |
| `internal/service/*_test.go` | Published core orchestrators exercised with server providers/adapters; not another production core. |
| `test/smoke/crypto` | Direct `NewTestableServer` wiring, policies, metadata, crypto, migration, requirements; not TLS/Zitadel interceptors. |
| `test/smoke/provider` | Constraint validation and reflection over seven ProviderOutput arms; explicit NoOutput. |
| `test/smoke/store` | Canonical core store wire round-trips/constraints; fake ciphertext round-trip is not encryption. |
| `vault-storage` | Separate-module adapter tests and production-catalog validation. |
| `embed` | Public direct-call tests exist but are not included in standard `test`/`test-race` Make scopes. Root lint typechecks the package. |
| `test/integration/auth` | Network/Zitadel tests only with `integration` and `zitadel` tags plus bootstrap credentials/TLS. |
| Shared provider contract | Tests software and loopback; OpenSSL is absent from its backend table. OpenSSL has separate interop tests. |
| `vault_plugin` | Default tags exclude it; tagged lint finds the panic and seven revive findings. |

Evidence: `citius-server/internal/cmd/server/testable.go:45`,
`citius-server/test/smoke/provider/smoke_test.go:205`,
`citius-server/test/smoke/store/smoke_test.go:101`,
`citius-server/vault-storage/template/catalog_test.go:153`,
`citius-server/embed/embed_test.go:25`, `citius-server/Makefile:147`,
`citius-server/internal/provider/contract_test.go:29`,
`citius-server/internal/provider/contract_test.go:30`,
`citius-server/internal/provider/openssl/sign_digest_test.go:92`,
`citius-server/test/integration/auth/README.md:10`.

## Observed validation

| Check | Observed result |
|---|---|
| Root default golangci-lint | Passed, 0 issues. |
| `vault-storage` golangci-lint | Passed, 0 issues. |
| Server `proto` Buf lint | Passed. |
| `vault_plugin` lint | Failed: eight issues, including the panic at `vault_wiring.go:92` and seven exported-name/stuttering revive findings. |
| Focused editor tests | 85 passed, four wiring tests failed because the editor runner lacked working cgo/OpenSSL. |
| Explicit cgo wiring retry | `Test(NewFactorySet\|ServedServices)` passed in `internal/cmd/server`. |
| Focused status/auth/provider/keymanagement/crypto tests | Passed in the explicitly selected environment. |
| Real-provider/proto smoke `./test/smoke/... -count=1` | Crypto, provider and store packages passed with cgo/sysroot. |
| Read-only root/adapter import/module inspection | Passed; released core/API identities and local adapter replacement confirmed. |
| Synthetic concurrency probe | Two repositories sharing storage but independent locks both created the same name: 2 successful creates, 2 stored roots. Explicit shared lock control: 1 successful create, 1 root. Only synthetic nonsecret material was used; probe was outside the repository. |
| Default catalog path calculation | Confirmed source-relative helper points to missing `internal/proto/standard_algorithms.json`; Make and container explicit catalog paths exist. |
| Full race suites and full `make ci` | **Unconfirmed**. Do not infer full green from focused tests. |
| Diff script / linter negative controls | Source/config verified; execution and negative-control results remain unconfirmed. |
| Live auth, FIPS deployment, provider publishing, container build | **Unconfirmed**; not run. |

A complete production security/audit assessment and
remote CI state remain unconfirmed.