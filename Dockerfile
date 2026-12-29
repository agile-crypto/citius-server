# Multi-stage build for the Citius (caas) gRPC server.
#
# Build context is the citius-server repository root so the Go workspace
# (go.work with the vault-storage module) and the proto catalog are available.
#
# The server links against OpenSSL through the ossl-go cgo binding for its
# cryptographic provider, which requires OpenSSL >= 3.2 (for the threads API in
# <openssl/thread.h>). Debian trixie ships OpenSSL 3.5, so both the build and
# runtime images are trixie-based with cgo enabled.
#
# The build stage links the binary against whatever libssl-dev apt resolves
# at build time; the runtime stage separately installs libssl3. Because
# trixie's apt repo is a moving target, an unpinned `apt-get install` in each
# stage can resolve to different point releases depending on exactly when
# each RUN layer last executed (e.g. one layer cache-hits from an older
# build while the other is invalidated and fetches a newer package index) --
# producing a binary linked against a newer libcrypto than the runtime image
# ships, which fails at startup with "libcrypto mismatch" instead of at
# build time. Pinning both stages to the same OpenSSL package version closes
# that gap: either they match, or `apt-get install` fails the build loudly.
ARG OPENSSL_PKG_VERSION=3.5.10-1~deb13u1

FROM golang:1.26-trixie AS build
ARG OPENSSL_PKG_VERSION
WORKDIR /src

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config \
      libssl-dev=${OPENSSL_PKG_VERSION} \
      g++ cmake ninja-build perl curl ca-certificates binutils \
 && rm -rf /var/lib/apt/lists/*

# Copy the workspace manifests first for layer caching.
COPY go.work go.work.sum ./
COPY go.mod go.sum ./
COPY vault-storage/go.mod vault-storage/go.sum ./vault-storage/
RUN go mod download all || true

# internal/provider/awslc links the pinned AWS-LC v5.18.0 archive (static,
# symbol-prefixed, so it shares the binary with OpenSSL). It is not in the Go
# module: the module's own scripts/build-awslc.sh builds it from the pinned,
# sha256-checked source, as `make awslc-archive` does. Nothing of it is
# needed at run time: the archive is linked statically.
ENV AWSLC_PREFIX=/opt/awslc-v5.18.0-default
RUN go mod download github.com/agile-crypto/awslc-go \
 && AWSLC_PREFIX="$AWSLC_PREFIX" sh "$(go list -m -f '{{.Dir}}' github.com/agile-crypto/awslc-go)/scripts/build-awslc.sh"
ENV PKG_CONFIG_PATH=$AWSLC_PREFIX/lib/pkgconfig

# Copy the full source and build the server binary with cgo + OpenSSL.
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -o /out/caas-server ./internal/cmd/server/main

FROM debian:trixie-slim
ARG OPENSSL_PKG_VERSION
WORKDIR /app
# openssl-provider-fips is the upstream FIPS provider (fips.so) built by
# Debian; openssl is the CLI fips_setup.sh needs for `openssl fipsinstall`
# and its self-check. All three are pinned to the same OpenSSL package
# version as the build stage's libssl-dev (see ARG above).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
      libssl3=${OPENSSL_PKG_VERSION} \
      openssl=${OPENSSL_PKG_VERSION} \
      openssl-provider-fips=${OPENSSL_PKG_VERSION} \
 && rm -rf /var/lib/apt/lists/*

# Both OpenSSL instances are on by default: "openssl" (the default provider)
# and "openssl-fips" (a separate library context restricted to the FIPS
# provider). fips_setup.sh runs fipsinstall against this image's fips.so,
# writes the activation config, and fails the build unless fips=yes fetches
# SHA-256 and refuses MD5. The config holds no secret, so it is made
# readable for a non-root user. To run without the FIPS instance, start the
# container with OPENSSL_FIPS_CONFIG= (empty).
# fips_setup.sh creates its directories under umask 077, so every level is
# opened up to read-only for others here.
COPY scripts/fips_setup.sh /app/scripts/fips_setup.sh
RUN /app/scripts/fips_setup.sh /etc/citius/fips \
 && chmod 755 /etc/citius /etc/citius/fips \
 && chmod 644 /etc/citius/fips/*.cnf
ENV OPENSSL_FIPS_CONFIG=/etc/citius/fips/fips_activate.cnf

COPY --from=build /out/caas-server /app/caas-server
COPY --from=build /src/proto/standard_algorithms.json /app/proto/standard_algorithms.json

# Run unprivileged. The server writes nothing to disk (storage is in
# memory), so the user owns no files: the binary, catalog and FIPS config
# stay root-owned and read-only to it, and a compromised process cannot
# change them. The UID is numeric so Kubernetes' runAsNonRoot can verify it.
# The port is above 1024, so no capability is needed to bind it.
RUN groupadd --system --gid 10001 citius \
 && useradd --system --uid 10001 --gid citius --no-create-home \
      --home-dir /nonexistent --shell /usr/sbin/nologin citius
USER 10001:10001

# The server only logs, and carries on without openssl-fips, when it cannot
# load the FIPS config; fail the build instead if the runtime user cannot
# read it.
RUN test -r "$OPENSSL_FIPS_CONFIG" && test -r /etc/citius/fips/fipsmodule.cnf

EXPOSE 50051
ENTRYPOINT ["/app/caas-server"]
# With AUTH_ENABLED=false the server binds loopback only (citius-server#32),
# which is not reachable through `docker run -p`. For a local container with
# auth off, override the command with -addr :50051 -allow-unauthenticated-remote
# (see README); otherwise turn auth on with TLS.
CMD ["-addr", "127.0.0.1:50051", "-catalog", "/app/proto/standard_algorithms.json"]
