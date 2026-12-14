# Citius Server

A reference implementation of the [Abstract Cryptographic API](https://github.com/agile-crypto/api) — a
transport-agnostic, provider-agnostic, policy-driven cryptographic service. It
lets applications express cryptographic *intent* ("I need a signing key") and
have a policy resolve the concrete algorithm, so keys can be governed and
migrated centrally (including the move to post-quantum) without changing call
sites.

> [!WARNING]
> **Not ready for production.** This is an early reference implementation under
> active development. It supports only a subset of the API surface, a small set
> of algorithms, and an in-memory backend. Interfaces, wire formats, and
> persistence are all subject to change. See the [Roadmap](#roadmap) for what is
> planned.

## What works today

The server exposes five gRPC services from the API spec:

| Service | Supported operations |
|---|---|
| `KeyManagementService` | `CreateKey`, `ReadKey`, `ListKeys`, `TransformKey`, `MigrateKey`, `ValidateKeyOperation` (migrate intent) |
| `CryptoService` | `Sign`, `Verify`, `DigestSign`, `DigestVerify`, `Encrypt`, `Decrypt` |
| `CryptoPolicyService` | `CreateCryptoPolicy`, `ReadCryptoPolicy`, `UpdateCryptoPolicy` |
| `AlgorithmDiscoveryService` | `ListTemplates`, `GetTemplate`, `ListScopes` |
| `ProviderService` | `ListProviders`, `GetProvider`, `ListProviderInstances`, `GetProviderInstance`, `MatchProviders` (read-only; instance registration is not implemented) |

- **Algorithms:** ECDSA (P-256/P-384/P-521), RSA-PSS and RSA-PKCS#1v1.5
  (2048/3072/4096), Ed25519 (pure and prehashed), and ML-DSA-44/65/87
  (post-quantum), defined per template in the algorithm catalog.
- **Providers:** a pure-Go software provider and an OpenSSL provider (via
  OpenSSL 3.5+, with an optional FIPS-restricted mode) are both registered
  and implement the full sign/verify/encrypt/decrypt surface at the
  provider layer; a loopback provider is available for testing. Sign,
  verify, prehashed sign/verify, and symmetric encrypt/decrypt are exposed
  over gRPC; MAC, key wrapping/derivation/agreement, digest/XOF, and random
  generation exist as provider capabilities but aren't wired to a handler
  yet (see [Roadmap](#roadmap)).
- **Templates & policies** are loaded from a JSON catalog
  (`proto/standard_algorithms.json`).
- **Storage** is in-memory (non-persistent).
- **Auth** (bearer-token authn/authz via [Zitadel]) is optional and off by
  default.

## Quick start

```sh
# Build and run on 127.0.0.1:50051 with the default algorithm catalog (no auth, no TLS)
make run

# Or run straight from source
make run-dev

# Enable gRPC reflection for grpcurl exploration
GRPC_REFLECTION=1 make run-dev
```

The server binary accepts:

```
-addr                          gRPC listen address, host:port or unix:/path
                               (default 127.0.0.1:50051)
-http-addr                     REST/JSON listen address, host:port or unix:/path
                               (default $HTTP_ADDR; empty opens no HTTP port)
-http-max-body-bytes           largest REST request body (default 4194304,
                               $HTTP_MAX_BODY_BYTES)
-allow-unauthenticated-remote  with AUTH_ENABLED=false, allow non-loopback binds
                               and turn off the REST Host check (default off,
                               $ALLOW_UNAUTHENTICATED_REMOTE)
-catalog                       path to standard_algorithms.json
-tls-cert                      TLS certificate (PEM) for gRPC and REST; required
                               when AUTH_ENABLED=true
-tls-key                       TLS private key (PEM) for gRPC and REST; required
                               when AUTH_ENABLED=true
-grpc-reflection               register the gRPC reflection service (default off)
-fips-config                   OpenSSL config activating the FIPS provider;
                               registers the openssl-fips instance
                               (default $OPENSSL_FIPS_CONFIG)
```

With `AUTH_ENABLED=false` the server is local-only: `-addr` and `-http-addr`
may bind only a loopback address (`127.0.0.1`, `[::1]`, `localhost`) or a Unix
socket (`unix:/path`, created with mode 0600, a stale socket replaced at start
and removed at shutdown). Any other bind fails at start unless
`-allow-unauthenticated-remote` is set, which logs a warning. This is a
breaking change: the default `-addr` used to be `:50051` (all interfaces).

### Container image

```sh
make docker-build                      # or CONTAINER_ENGINE=podman make docker-build
docker run --rm -p 127.0.0.1:50051:50051 -p 127.0.0.1:8080:8080 -e AUTH_ENABLED=false \
  --read-only --cap-drop=ALL --security-opt no-new-privileges citius-server:local \
  -addr :50051 -http-addr :8080 -allow-unauthenticated-remote \
  -catalog /app/proto/standard_algorithms.json
```

The image's default command binds `127.0.0.1:50051`, which is loopback inside
the container and cannot be reached through `-p`. For a local `docker run`
with auth off, pass `-allow-unauthenticated-remote` as above and publish the
ports on the host's loopback only. For anything else, turn auth on (with TLS).

The container runs as the unprivileged user `citius` (UID/GID 10001), which
owns no files; the binary, catalog and FIPS config are root-owned and
read-only to it. The server writes nothing to disk, so it runs with a
read-only root filesystem and no capabilities, as above.

The image registers both OpenSSL instances by default: `openssl` (the default
provider) and `openssl-fips` (its own library context, restricted to the FIPS
provider). It installs Debian's `openssl-provider-fips`, runs
`scripts/fips_setup.sh` during the build, and sets `OPENSSL_FIPS_CONFIG`; the
build fails if the FIPS provider does not activate and restrict. A request
picks one by naming it (`provider_id`) or by a requirement such as
`fips_140_certified`. Start with `-e OPENSSL_FIPS_CONFIG=` to leave the FIPS
instance out. Debian builds `fips.so` from source, so it is the FIPS provider
code, not a CMVP-validated binary.

## Talking to the server

Use the Citius [Go SDK](https://github.com/agile-crypto/citius-go-sdk) as a client. A typical
intent-based flow — create a key by policy, sign by name, then transform the key
to a post-quantum algorithm without touching the call site:

```go
// Create a key by intent — the policy resolves the concrete algorithm.
_, err := kmClient.CreateKey(ctx,
    keymanagement.NewCreateKeyRequest("contract-signing-key", "prod-signing", scope.SignatureStandard))

// Sign by name — no algorithm identifier at the call site.
resp, err := cryptoClient.Sign(ctx,
    crypto.NewSignRequest("contract-signing-key", payload))

// Later: migrate to post-quantum. Existing Sign/Verify call sites are unchanged.
_, err = kmClient.TransformKey(ctx,
    keymanagement.NewTransformKeyRequest("contract-signing-key", scope.SignatureStandard).
        WithSecurityProperties(&common.SecurityProperties{QuantumSafe: true}))
```

See the SDK's [`examples/`](https://github.com/agile-crypto/citius-go-sdk/tree/main/examples) directory for complete,
runnable clients (including TLS and token auth).

## REST/JSON

`-http-addr` starts a REST listener that serves the `google.api.http` routes
of the same services as gRPC (key management, crypto, crypto policy,
discovery, providers); routes of services that are not served return 404.

```sh
go run ./internal/cmd/server/main -http-addr 127.0.0.1:8080
curl -s localhost:8080/v1/templates
curl -s -X POST localhost:8080/v1/sign/my-key \
  -H 'Content-Type: application/json' -d '{"input":"aGVsbG8=","noContext":{}}'
```

**One server, two transports.** The gateway never calls handlers directly:
every REST call becomes a gRPC call to an in-process server built by the same
constructor, with the same interceptors and services as the external one. So
authentication, authorization, key scoping and errors are exactly the gRPC
ones; the REST gateway adds no authorization or domain rules of its own. See
[ADR 0001](https://github.com/agile-crypto/citius-plans/blob/main/docs/adr/0001-rest-via-grpc-interceptors.md)
and the [glossary](https://github.com/agile-crypto/citius-plans/blob/main/GLOSSARY.md).

**TLS.** REST uses `-tls-cert`/`-tls-key` whenever they are set, as gRPC does,
and then serves HTTPS only. With `AUTH_ENABLED=true` they are required.
`AUTH_ENABLED` switches auth for both transports.

**JSON.** Requests and responses are protojson. Output uses camelCase field
names and includes unset fields (a failed Verify shows `"valid": false`);
`bytes` fields are base64. Input accepts camelCase or proto field names.

**Request rules.**
- Only the `Authorization` header is passed on (as gRPC metadata); other
  headers, including `Grpc-Metadata-*`, are dropped.
- A request with a body must send `Content-Type: application/json`
  (parameters such as `; charset=utf-8` are fine). A request with no body
  needs none and is read as `{}`.
- Bodies over `-http-max-body-bytes` are refused.
- Unknown fields and malformed JSON are refused.
- Routes with a body take no query parameters. Other routes take only the
  request's fields that are not in the path, as dotted paths in either
  spelling (`scope_spec.aead.scope` or `scopeSpec.aead.scope`).
- A body value for a path variable (`name`, `keyName`, `instance.instanceId`,
  ...) must equal the path, or be absent.
- A key name is one path segment: a name containing `/` cannot be reached
  over REST (404).
- At the pinned citius-api-go v0.3.0, `POST /v1/verify/publickey` is Verify on
  a key named `publickey`. api#7 moves VerifyWithPublicKey to its own route.

**Errors.** Every error body is `{"code": <gRPC code>, "message": <text>}`,
with no `details`. Domain errors keep their code and outermost message, as
over gRPC; any other error is `500 {"code": 13, "message": "internal error"}`.
Refusals by the REST layer have fixed texts and never echo input:

| HTTP | code | message |
|---|---|---|
| 404 | 5 | `not found` (unknown route) |
| 405 | 12 | `method not allowed` |
| 413 | 8 | `request body too large` |
| 415 | 3 | `content type must be application/json` |
| 400 | 3 | `invalid request body` |
| 400 | 3 | `invalid query parameter` |
| 400 | 3 | `name in path and body differ` |
| 403 | 7 | `host not allowed` |
| 501 | 12 | the RPC's message (not implemented yet) |

**Trust model with auth off.** Without auth anyone who can reach a listener
can call every RPC, so an auth-off server binds only loopback or Unix
sockets (see the flags above). On a TCP REST listener it also checks `Host`:
only `localhost`, `127.0.0.1` or `[::1]` with the listener's port is
accepted, else 403. This stops a web page from reaching the server through
DNS rebinding. A Unix-socket listener accepts any `Host`.
`-allow-unauthenticated-remote` turns off both the bind restriction and the
Host check. Behind a reverse proxy, turn auth on. See
[ADR 0002](https://github.com/agile-crypto/citius-plans/blob/main/docs/adr/0002-unauthenticated-mode-is-local-only.md).

## Optional authentication

Bearer-token authn/authz is provided via [Zitadel]. It is disabled by default;
when enabled, TLS is mandatory. A local Zitadel stack can be bootstrapped with
`make zitadel-up`, and `start-server-with-auth.sh` runs the server against it.

Key environment variables (`AUTH_ENABLED`, `ZITADEL_ISSUER`,
`INTROSPECT_ID`, `INTROSPECT_SECRET`, `EXPECTED_AUDIENCE`, …) are read at
startup — see `internal/auth/config.go`.

## Development

```sh
make build       # compile all packages
make test        # unit tests
make test-race   # unit tests with the race detector
make lint        # golangci-lint + buf lint
make proto       # regenerate Go code from proto definitions
make help        # list all targets
```

## Roadmap

This implementation is actively evolving toward broader coverage of the API
spec. Planned work, roughly in scope order:

- **Functions:** expose MAC, key agreement, encapsulation/decapsulation, key
  wrapping/derivation, digest/XOF, random generation and rotation over gRPC.
- **Algorithms:** expand coverage within each primitive.
- **Provider backends:** additional backends and capabilities — PKCS#11,
  KMS, JCA.
- **Knowledge base:** richer templates and their security properties.
- **gRPC Gateway** for REST/HTTP access.
- **Persistent storage** with encryption at rest.
- **Hierarchical policy** with regulatory profiles.
- **Deployment modes:** local library, remote service, and hybrid (centralized
  policy/control-plane for key evolution).
- **Declarative policy** allowing the system to self-manage key evolution.
- **Packaging:** Dockerfile and Kubernetes support.

[Zitadel]: https://zitadel.com/
</content>
</invoke>
