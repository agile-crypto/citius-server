// Package main is the entry-point for the standalone CaaS gRPC server.
//
//   - Parse flags into a runConfig and load auth.Config from environment.
//   - run wires the factory set, builds the external gRPC server and, when
//     -http-addr is set, an in-process one that the REST gateway calls
//     (citius-server#32, ADR 0001), both from newGRPCServer.
//   - The listener policy keeps an auth-off server local-only (ADR 0002).
//   - Block until SIGINT / SIGTERM or a listener fails, then shut down:
//     HTTP first, then both gRPC servers.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"github.com/agile-crypto/citius-server/internal/auth"
	"github.com/agile-crypto/citius-server/internal/rest"
)

func main() {
	cfg := runConfig{}
	flag.StringVar(&cfg.addr, "addr", "127.0.0.1:50051",
		"gRPC listen address (host:port or unix:/path); with AUTH_ENABLED=false only loopback or unix: is allowed")
	flag.StringVar(&cfg.httpAddr, "http-addr", os.Getenv("HTTP_ADDR"),
		"REST/JSON listen address (host:port or unix:/path); empty (the default) opens no HTTP port")
	flag.StringVar(&cfg.catalog, "catalog", defaultCatalogPath(), "path to standard_algorithms.json")
	flag.StringVar(&cfg.tlsCert, "tls-cert", os.Getenv("TLS_CERT_FILE"),
		"path to TLS certificate (PEM); required when AUTH_ENABLED=true; used by gRPC and REST")
	flag.StringVar(&cfg.tlsKey, "tls-key", os.Getenv("TLS_KEY_FILE"),
		"path to TLS private key (PEM); required when AUTH_ENABLED=true; used by gRPC and REST")
	flag.StringVar(&cfg.fipsConfig, "fips-config", os.Getenv("OPENSSL_FIPS_CONFIG"),
		"path to an OpenSSL config activating the fips provider (see openssl.WithFIPS); "+
			"when unset, no openssl-fips provider is registered")
	flag.BoolVar(&cfg.reflection, "grpc-reflection", os.Getenv("GRPC_REFLECTION") == "true",
		"register the gRPC reflection service. Default false; production deployments should leave it off. "+
			"When true, reflection RPCs bypass authentication and authorization \u2014 a deliberate carve-out "+
			"so `grpcurl list` works. Treat enabling this as exposing the API surface to anonymous callers.")
	flag.BoolVar(&cfg.health, "grpc-health", false, "register the gRPC health service (default: false).")
	flag.BoolVar(&cfg.allowRemote, "allow-unauthenticated-remote", os.Getenv("ALLOW_UNAUTHENTICATED_REMOTE") == "true",
		"with AUTH_ENABLED=false, allow binding non-loopback addresses and turn off the REST Host check")
	maxBody := flag.String("http-max-body-bytes", os.Getenv("HTTP_MAX_BODY_BYTES"),
		"largest REST request body in bytes (default 4194304)")
	// TODO(mtls): add -mtls-ca to enable client-cert authentication as a defence-in-depth
	// layer alongside bearer-token introspection. Tracked in the auth roadmap.
	flag.Parse()

	cfg.httpMaxBodyBytes = rest.DefaultMaxBodyBytes
	if *maxBody != "" {
		n, err := strconv.ParseInt(*maxBody, 10, 64)
		if err != nil || n <= 0 {
			log.Fatal("-http-max-body-bytes: must be a positive integer")
		}
		cfg.httpMaxBodyBytes = n
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	authCfg, err := auth.LoadFromEnv()
	if err != nil {
		log.Fatalf("auth config: %v", err)
	}
	cfg.auth = authCfg

	if err := run(ctx, cfg, log.Default(), nil); err != nil {
		log.Fatalf("server: %v", err)
	}
}

// defaultCatalogPath returns the path to standard_algorithms.json relative
// to this source file.  This works during `go run` and development
// TODO: In a production container the -catalog flag should be used explicitly.
func defaultCatalogPath() string {
	_, f, _, ok := runtime.Caller(0)
	if !ok {
		return "proto/standard_algorithms.json"
	}
	return filepath.Join(filepath.Dir(f), "..", "..", "..", "proto", "standard_algorithms.json")
}
