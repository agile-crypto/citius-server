# Server — Makefile
#
# Targets:
#   ci          — CI entry point: lint + test-race + test-vault + smoke (merge gate)
#   awslc-archive — build the pinned AWS-LC v5.18.0 archive awslc-go links (once per AWSLC_PREFIX)
#   awslc-fips-archive — build the pinned AWS-LC FIPS 4.0.0 archive (once per AWSLC_FIPS_PREFIX)
#   ci-fips     — FIPS test build of the aws-lc-fips provider (vet + race tests, -tags awslc_fips)
#   build       — compile all internal packages
#   docker-build — build the local citius-server container image
#   test        — run all tests (no race detector)
#   test-race   — run all tests with race detector
#   test-vault  — run the Vault-plugin tests (vault_plugin build tag)
#   test-cover  — run tests with coverage report
#   smoke       — run smoke tests under test/smoke/...
#   vet         — go vet
#   lint        — lint-go + lint-proto
#   lint-go     — golangci-lint
#   lint-proto  — buf lint + buf breaking
#   fmt         — format Go source
#   proto       — generate Go code from proto definitions
#   generate    — go generate
#   clean       — remove build artifacts
#   test-pkg    — run a specific package's tests (PKG=internal/core)
#   run         — build and run the gRPC server (ADDR=:50051 CATALOG=path)
#   run-dev     — go run the gRPC server (no build artefact)
#   zitadel-up-server — boot Zitadel with the containerized Citius server
#   hooks       — install .githooks/ as the local git hooks directory (run once per clone)

.PHONY: help build docker-build test test-race test-vault test-cover smoke vet lint lint-go lint-proto
.PHONY: fmt proto generate clean ci test-pkg run run-dev run-dev-tls hooks _hooks-check
.PHONY: zitadel-up zitadel-up-server zitadel-up-dev zitadel-down zitadel-reset zitadel-reset-dev zitadel-nuke zitadel-env zitadel-login zitadel-login-all zitadel-smoke test-integration-auth-e2e test-integration-auth-human-e2e test-integration-auth-e2e-macos-podman

# Default goal: print help when `make` is run with no arguments.
.DEFAULT_GOAL := help

# ---------------------------------------------------------------------------
# Help — auto-generated from `## ` comments next to each target
# ---------------------------------------------------------------------------
help: ## Show this help (list all available targets)
	@printf "\n\033[1mUsage:\033[0m make <target> [VAR=value ...]\n\n"
	@printf "\033[1mTargets:\033[0m\n"
	@awk 'BEGIN {FS = ":.*##"} \
	     /^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2 }' \
	     $(MAKEFILE_LIST)
	@printf "\n\033[1mTunable variables (override on the command line):\033[0m\n"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "ADDR"     "gRPC listen address"   "$(ADDR)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "CATALOG"  "algorithm catalog path" "$(CATALOG)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "BIN_DIR"  "build output directory" "$(BIN_DIR)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "CONTAINER_ENGINE" "container CLI for docker-build" "$(CONTAINER_ENGINE)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "OPENSSL_PREFIX" "OpenSSL 3.5+ install used for cgo" "$(OPENSSL_PREFIX)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "OPENSSL_LIBDIR" "OpenSSL library directory" "$(OPENSSL_LIBDIR)"
	@printf "  \033[33m%-14s\033[0m %s (default: %s)\n" "AWSLC_PREFIX" "AWS-LC v5.18.0 archive install (make awslc-archive)" "$(AWSLC_PREFIX)"
	@printf "  \033[33m%-14s\033[0m %s (e.g. PKG=internal/core)\n" "PKG" "package for test-pkg"
	@printf "\n\033[1mExamples:\033[0m\n"
	@printf "  make run ADDR=:9000\n"
	@printf "  make test-pkg PKG=internal/policy\n"
	@printf "  make ci\n\n"

# ---------------------------------------------------------------------------
# Server runtime defaults (override on the command line, e.g. `make run ADDR=:9000`)
# ---------------------------------------------------------------------------
ADDR    ?= 127.0.0.1:50051
CATALOG ?= proto/standard_algorithms.json
BIN_DIR ?= bin
SERVER_BIN := $(BIN_DIR)/caas-server
SERVER_PKG := ./internal/cmd/server/main
CONTAINER_ENGINE ?= docker

MODULE := github.com/agile-crypto/citius-server

# ---------------------------------------------------------------------------
# OpenSSL 3.5+ toolchain (required by github.com/agile-crypto/ossl-go, a cgo
# dependency of internal/provider/openssl).
#
# A typical system OpenSSL (3.0.x / 1.1.1 are both common) predates what
# ossl-go's cgo preamble requires and fails to compile against it. Every
# recipe below is built and linked against OPENSSL_PREFIX instead; override
# it for a different install location, e.g. `make test OPENSSL_PREFIX=/usr`.
# ---------------------------------------------------------------------------
#
# The library directory depends on the OS: OpenSSL's Configure installs into
# lib/ on macOS (Homebrew included) and into lib64/ on 64-bit Linux, which is
# also what CI builds (--libdir=lib64). Override OPENSSL_LIBDIR for an install
# that differs, e.g. `make test OPENSSL_LIBDIR=/usr/lib/x86_64-linux-gnu`.
# ---------------------------------------------------------------------------
OPENSSL_PREFIX ?= /opt/openssl3.5.2
ifeq ($(shell uname -s),Darwin)
OPENSSL_LIBDIR ?= $(OPENSSL_PREFIX)/lib
else
OPENSSL_LIBDIR ?= $(OPENSSL_PREFIX)/lib64
endif
export PKG_CONFIG_PATH := $(OPENSSL_LIBDIR)/pkgconfig:$(PKG_CONFIG_PATH)
export CGO_LDFLAGS := -Wl,-rpath,$(OPENSSL_LIBDIR) $(CGO_LDFLAGS)

# ---------------------------------------------------------------------------
# AWS-LC (required by github.com/agile-crypto/awslc-go, a cgo dependency of
# internal/provider/awslc).
#
# awslc-go links a static AWS-LC archive that is not in the module: it is
# built from the pinned source by the module's own scripts/build-awslc.sh,
# as the module's RELEASING.md says (`make awslc-archive`). The default
# flavour is AWS-LC v5.18.0 with every symbol prefixed, so it links next to
# OpenSSL in one binary. Its pkg-config file (awslc-go.pc) is found through
# PKG_CONFIG_PATH; override AWSLC_PREFIX for another install location.
# ---------------------------------------------------------------------------
AWSLC_MODULE := github.com/agile-crypto/awslc-go
AWSLC_PREFIX ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/citius-server/awslc-v5.18.0-default
export PKG_CONFIG_PATH := $(AWSLC_PREFIX)/lib/pkgconfig:$(PKG_CONFIG_PATH)

.PHONY: awslc-archive
awslc-archive: ## Build the pinned AWS-LC v5.18.0 archive into AWSLC_PREFIX (needs curl, cmake, ninja, a C/C++ compiler, perl, go)
	go mod download $(AWSLC_MODULE)
	AWSLC_PREFIX="$(AWSLC_PREFIX)" sh "$$(go list -m -f '{{.Dir}}' $(AWSLC_MODULE))/scripts/build-awslc.sh"

# ---------------------------------------------------------------------------
# AWS-LC FIPS test build (the aws-lc-fips provider, build tag awslc_fips).
#
# The FIPS flavour links the AWS-LC FIPS 4.0.0 module (certificate #5596),
# built by the module's own script as its Security Policy section 11.1 says
# (`make awslc-fips-archive`). It is unprefixed, so it cannot share a binary
# with ossl-go: ci-fips tests only FIPS_PKGS, whose FIPS test binaries link no
# ossl-go (TestFIPSTestBuildHasNoOsslGo). The archive has its own prefix, and
# ci-fips its own GOCACHE, because Go's cgo cache keys an object on its
# include path, not on the headers in it. Its awslc-go.pc goes first on
# PKG_CONFIG_PATH, ahead of the default flavour's.
# ---------------------------------------------------------------------------
AWSLC_FIPS_PREFIX ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/citius-server/awslc-fips-1276fc7d
AWSLC_FIPS_GOCACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/citius-server/gocache-fips
FIPS_PKGS := ./internal/provider/awslc/... ./internal/provider
FIPS_ENV := PKG_CONFIG_PATH="$(AWSLC_FIPS_PREFIX)/lib/pkgconfig" GOCACHE="$(AWSLC_FIPS_GOCACHE)"

.PHONY: awslc-fips-archive ci-fips
awslc-fips-archive: ## Build the pinned AWS-LC FIPS 4.0.0 archive into AWSLC_FIPS_PREFIX (needs curl, cmake, make, a C/C++ compiler, perl, go)
	go mod download $(AWSLC_MODULE)
	AWSLC_FLAVOUR=fips AWSLC_PREFIX="$(AWSLC_FIPS_PREFIX)" sh "$$(go list -m -f '{{.Dir}}' $(AWSLC_MODULE))/scripts/build-awslc.sh"

ci-fips: ## FIPS test build: go vet and race tests of FIPS_PKGS with -tags awslc_fips against the FIPS archive
	$(FIPS_ENV) go vet -tags awslc_fips $(FIPS_PKGS)
	$(FIPS_ENV) go test -race -count=1 -tags awslc_fips $(FIPS_PKGS)

# ---------------------------------------------------------------------------
# CI gate — MUST pass before merge
# ---------------------------------------------------------------------------
ci: _hooks-check lint test-race test-vault smoke ## CI entry point: lint + test-race + test-vault + smoke (merge gate)

# Warn (not fail) if the git hooks have not been installed in this clone.
_hooks-check:
	@if [ "$$(git config core.hooksPath 2>/dev/null)" != ".githooks" ]; then \
	    echo " Git hooks not installed. Run 'make hooks' to block bad pushes."; \
	fi

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
build: ## Compile all internal packages (+ vault-storage, via the go.work workspace)
	go build ./internal/... ./vault-storage/...

docker-build: ## Build the local citius-server:local Docker image
	command $(CONTAINER_ENGINE) build --tag citius-server:local .

# ---------------------------------------------------------------------------
# Run the gRPC server
# ---------------------------------------------------------------------------
# Compile to ./bin/caas-server and execute it.
# Override defaults: make run ADDR=:9000 CATALOG=/etc/caas/catalog.json
run: $(SERVER_BIN) ## Build and run the gRPC server (override ADDR= / CATALOG=)
	@echo "Starting CaaS gRPC server on $(ADDR) (catalog=$(CATALOG))"
	$(SERVER_BIN) -addr $(ADDR) -catalog $(CATALOG)

$(SERVER_BIN):
	@mkdir -p $(BIN_DIR)
	go build -o $(SERVER_BIN) $(SERVER_PKG)

TLS_CERT_FOLDER := bootstrap/zitadel/certs
TLS_CERT_FILE := $(TLS_CERT_FOLDER)/local.crt
TLS_KEY_FILE  := $(TLS_CERT_FOLDER)/local.key

# Fast-iteration variant: skips the binary, runs straight from source.
run-dev: ## Run the gRPC server via 'go run' (no build artefact) with gRPC reflection and health service enabled
	@echo "Starting CaaS gRPC server (go run) on $(ADDR)"
	go run $(SERVER_PKG) -addr $(ADDR) -catalog $(CATALOG) -grpc-reflection -grpc-health

ROOT_CA=$$(mkcert -CAROOT)/rootCA.pem ## Needs to be quoted because it contains spaces on macOS.
run-dev-tls: ## Run the gRPC server via 'go run' (no build artefact) with TLS and gRPC reflection enabled. Requires TLS cert and key files to exist, and a root CA to be installed via mkcert.
	@set -e; \
	if [ ! -f $(TLS_CERT_FILE) ]; then \
		echo "ERROR: TLS cert file $(TLS_CERT_FILE) not found. Run 'make zitadel-up' first."; \
		exit 1; \
	fi; \
	if [ ! -f $(TLS_KEY_FILE) ]; then \
		echo "ERROR: TLS key file $(TLS_KEY_FILE) not found. Run 'make zitadel-up' first."; \
		exit 1; \
	fi;
	@echo "INFO: Starting CaaS gRPC server (go run) on $(ADDR) with TLS and gRPC reflection enabled"
	@echo "INFO: Use 'grpcurl -cacert "$(ROOT_CA)" localhost:50051 list' to list services"
	@echo "INFO: Use 'grpcurl -cacert "$(ROOT_CA)" 127.0.0.1:50051 grpc.health.v1.Health/Check' to check health"
	@echo "INFO: TLS Setting used: TLS_CERT_FILE=$(TLS_CERT_FILE) TLS_KEY_FILE=$(TLS_KEY_FILE)"
	go run $(SERVER_PKG) -addr $(ADDR) -catalog $(CATALOG) -tls-cert $(TLS_CERT_FILE) -tls-key $(TLS_KEY_FILE) -grpc-reflection -grpc-health


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------
test: ## Run all unit tests (no race detector)
	go test ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login -count=1
	cd bootstrap/zitadel/setup-auth && GOWORK=off go test ./... -count=1

test-race: ## Run all unit tests with the race detector
	go test ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login -race -count=1
	# setup-auth is its own module, outside go.work.
	cd bootstrap/zitadel/setup-auth && GOWORK=off go test ./... -race -count=1

test-vault: ## Run the Vault-plugin tests (vault_plugin build tag) in vault-storage
	# vault-storage/app and vault-storage/integration only build with the tag.
	go test -tags vault_plugin ./vault-storage/... -race -count=1

test-cover: ## Run tests and generate HTML coverage report
	go test ./internal/... ./vault-storage/... -coverprofile=coverage.out -count=1
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

test-pkg: ## Run a specific package's tests (PKG=internal/core)
	go test ./$(PKG)/... -v -count=1

smoke: ## Run smoke tests under test/smoke/...
	go test ./test/smoke/... -v -count=1

# ---------------------------------------------------------------------------
# Static analysis
# ---------------------------------------------------------------------------
vet: ## Run 'go vet' on all internal packages (+ vault-storage)
	go vet ./internal/... ./vault-storage/... ./bootstrap/zitadel/interactive-login

lint: lint-go lint-proto ## Run all linters (Go + proto)

lint-go: ## Run golangci-lint on the whole module + vault-storage (gen/ excluded via .golangci.yml)
	golangci-lint run ./...
	# `./...` from the root never crosses into vault-storage/ (a separate module)
	# even under go.work, so lint it as its own invocation. golangci-lint walks
	# up parent directories for config, so it still runs against .golangci.yml
	# at the repo root (confirmed: reports "Used config file ../.golangci.yml").
	# citius-core is no longer part of this repo (published externally,
	# §7) -- linting it is that repo's own responsibility now.
	cd vault-storage && golangci-lint run ./...

lint-proto: ## Run 'buf lint' on the proto tree
	cd proto && buf lint
	@echo "buf lint passed"

# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------
fmt: ## Format Go source (gofmt + goimports)
	gofmt -w .
	goimports -w .

# ---------------------------------------------------------------------------
# Proto code generation
# ---------------------------------------------------------------------------
proto: ## Generate Go code from proto definitions (buf generate)
	# --path server: only proto/server/** generates Go here. proto/api/** stays
	# in the build for import resolution (proto/server/** imports api/types/*),
	# but its Go is no longer generated locally -- code for it comes from the
	# github.com/agile-crypto/citius-api-go dependency instead.
	cd proto && buf generate --path server
	@echo "Proto generation complete"

# ---------------------------------------------------------------------------
# Go generate
# ---------------------------------------------------------------------------
generate: ## Run 'go generate' across internal/...
	go generate ./internal/...

# ---------------------------------------------------------------------------
# Git hooks — run once after cloning
# ---------------------------------------------------------------------------
hooks: ## Install .githooks/ as the local git hooks directory (run once per clone)
	git config core.hooksPath .githooks
	@echo "Git hooks installed from .githooks/"

# ---------------------------------------------------------------------------
# Clean
# ---------------------------------------------------------------------------
clean: ## Remove build artefacts, coverage reports, and Go caches
	rm -rf coverage.out coverage.html $(BIN_DIR)
	go clean -cache -testcache

# ---------------------------------------------------------------------------
# Zitadel local stack (bootstrap/zitadel)
# ---------------------------------------------------------------------------
ZITADEL_DIR := bootstrap/zitadel

zitadel-up: ## Boot the local Zitadel stack and seed the citius project
	$(ZITADEL_DIR)/bootstrap.sh up

zitadel-up-server: ## Boot Zitadel with the containerized Citius server enabled
	CITIUS_SERVER=1 $(ZITADEL_DIR)/bootstrap.sh up

zitadel-up-dev: ## Like zitadel-up but also provisions a human console-UI admin account
	CITIUS_DEV_CONSOLE=1 $(ZITADEL_DIR)/bootstrap.sh up

zitadel-down: ## Stop the local Zitadel stack (preserve data volumes)
	$(ZITADEL_DIR)/bootstrap.sh down

zitadel-reset: ## Stop the stack and wipe data volumes
	$(ZITADEL_DIR)/bootstrap.sh reset

zitadel-reset-dev: ## Like zitadel-reset but also provisions a human console-UI admin account
	CITIUS_DEV_CONSOLE=1 $(ZITADEL_DIR)/bootstrap.sh reset

zitadel-nuke: ## Wipe everything including .env (next up regenerates all secrets)
	$(ZITADEL_DIR)/bootstrap.sh nuke

zitadel-env: ## Print sourced env entries written by bootstrap.sh
	$(ZITADEL_DIR)/bootstrap.sh env

zitadel-smoke: ## Preflight: verify citius-stack.json points at a reachable, CA-trusted stack
	$(ZITADEL_DIR)/smoke-test.sh

zitadel-login: ## Complete hosted PKCE login for PERSONA=<demo username>
	@test -n "$(PERSONA)" || (echo "ERROR: set PERSONA=citius-ciso, citius-producer, or citius-consumer" && exit 1)
	$(ZITADEL_DIR)/bootstrap.sh login "$(PERSONA)"

zitadel-login-all: ## Complete hosted PKCE login for all three demo personas
	@for persona in citius-ciso citius-producer citius-consumer; do \
	  $(ZITADEL_DIR)/bootstrap.sh login "$$persona" || exit; \
	done

ZITADEL_ENV_FILE := $(ZITADEL_DIR)/citius-zitadel.env
ZITADEL_TLS_CERT := $(ZITADEL_DIR)/certs/local.crt
ZITADEL_TLS_KEY  := $(ZITADEL_DIR)/certs/local.key

test-integration-auth-e2e: ## One-shot: build, start caas-server, run auth integration suite, tear server down
	@test -f $(ZITADEL_ENV_FILE) || (echo "ERROR: $(ZITADEL_ENV_FILE) not found - run make zitadel-up first" && exit 1)
	@test -f $(ZITADEL_TLS_CERT) || (echo "ERROR: $(ZITADEL_TLS_CERT) not found - run make zitadel-up first" && exit 1)
	@go build -o $(SERVER_BIN) $(SERVER_PKG)
	@bash -c '\
	  set -e; \
	  log=$$(mktemp -t caas-server.XXXXXX.log); \
	  env $$(grep -v "^#" $(ZITADEL_ENV_FILE) | sed "s/^export //") \
	    TLS_CERT_FILE=$(abspath $(ZITADEL_TLS_CERT)) TLS_KEY_FILE=$(abspath $(ZITADEL_TLS_KEY)) \
	    $(SERVER_BIN) -addr $(ADDR) -catalog $(CATALOG) >"$$log" 2>&1 & \
	  pid=$$!; \
	  trap "kill $$pid 2>/dev/null; wait $$pid 2>/dev/null; rm -f \"$$log\"" EXIT INT TERM; \
	  port=$$(printf "%s" "$(ADDR)" | sed "s/.*://"); \
	  echo "waiting for caas-server (pid=$$pid) on :$$port ..."; \
	  for i in $$(seq 1 50); do \
	    if ! kill -0 $$pid 2>/dev/null; then echo "caas-server died early; log:"; cat "$$log"; exit 1; fi; \
	    if (exec 3<>/dev/tcp/127.0.0.1/$$port) 2>/dev/null; then exec 3<&-; exec 3>&-; break; fi; \
	    sleep 0.1; \
	  done; \
	  if ! (exec 3<>/dev/tcp/127.0.0.1/$$port) 2>/dev/null; then echo "caas-server never listened; log:"; cat "$$log"; exit 1; fi; \
	  exec 3<&-; exec 3>&-; \
	  echo "caas-server up; running tests"; \
	  env $$(grep -v "^#" $(ZITADEL_ENV_FILE) | sed "s/^export //") $(HUMAN_AUTH_ENV) \
	    go test -tags "integration zitadel" -count=1 ./test/integration/auth/...; \
	  rc=$$?; \
	  echo "tests exited rc=$$rc; shutting caas-server down"; \
	  exit $$rc \
	'

test-integration-auth-human-e2e: ## Run auth E2E with hosted-login tokens for all demo personas
	@test -s $(ZITADEL_DIR)/tokens/citius-ciso.token || (echo "ERROR: missing CISO token; run make zitadel-login-all" && exit 1)
	@test -s $(ZITADEL_DIR)/tokens/citius-producer.token || (echo "ERROR: missing producer token; run make zitadel-login-all" && exit 1)
	@test -s $(ZITADEL_DIR)/tokens/citius-consumer.token || (echo "ERROR: missing consumer token; run make zitadel-login-all" && exit 1)
	@$(MAKE) test-integration-auth-e2e HUMAN_AUTH_ENV='CITIUS_CISO_TOKEN_FILE=$(abspath $(ZITADEL_DIR)/tokens/citius-ciso.token) CITIUS_PRODUCER_TOKEN_FILE=$(abspath $(ZITADEL_DIR)/tokens/citius-producer.token) CITIUS_CONSUMER_TOKEN_FILE=$(abspath $(ZITADEL_DIR)/tokens/citius-consumer.token)'

test-integration-auth-e2e-macos-podman: ## One-shot (macOS/Podman): start caas-server via scripts/run_server.sh, run auth integration suite, tear server down
	@test -f $(ZITADEL_ENV_FILE) || (echo "ERROR: $(ZITADEL_ENV_FILE) not found - run 'ENGINE=podman make zitadel-up' first" && exit 1)
	@bash -c '\
	  set -e; \
	  bash ./scripts/run_server.sh & \
	  pid=$$!; \
	  trap "kill $$pid 2>/dev/null; wait $$pid 2>/dev/null" EXIT INT TERM; \
	  port=$$(printf "%s" "$(ADDR)" | sed "s/.*://"); \
	  echo "waiting for caas-server (run_server.sh pid=$$pid) on :$$port ..."; \
	  for i in $$(seq 1 100); do \
	    if ! kill -0 $$pid 2>/dev/null; then echo "run_server.sh exited early"; exit 1; fi; \
	    if (exec 3<>/dev/tcp/127.0.0.1/$$port) 2>/dev/null; then exec 3<&-; exec 3>&-; break; fi; \
	    sleep 0.1; \
	  done; \
	  if ! (exec 3<>/dev/tcp/127.0.0.1/$$port) 2>/dev/null; then echo "caas-server never listened on :$$port"; exit 1; fi; \
	  exec 3<&-; exec 3>&-; \
	  echo "caas-server up; running tests"; \
	  set +e; \
	  go test -tags "integration zitadel" -count=1 ./test/integration/auth/...; \
	  rc=$$?; \
	  echo "tests exited rc=$$rc; shutting caas-server down"; \
	  exit $$rc \
	'
