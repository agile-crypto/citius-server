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
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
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
	healthProbe := flag.String("health-probe", "",
		"probe mode: call grpc.health.v1.Health/Check on this address (e.g. localhost:50051), "+
			"exit 0 if SERVING and 1 otherwise, without starting a server. For container healthchecks.")
	healthProbePlaintext := flag.Bool("health-probe-plaintext", false,
		"with -health-probe, connect without TLS (only for servers started without -tls-cert/-tls-key).")
	flag.BoolVar(&cfg.health, "grpc-health", false, "register the gRPC health service (default: false). When true, grpc.health.v1.Health/Check "+
		"bypasses authentication and authorization so probes need no token; it only reveals the serving status.")
	flag.BoolVar(&cfg.allowRemote, "allow-unauthenticated-remote", os.Getenv("ALLOW_UNAUTHENTICATED_REMOTE") == "true",
		"with AUTH_ENABLED=false, allow binding non-loopback addresses and turn off the REST Host check")
	maxBody := flag.String("http-max-body-bytes", os.Getenv("HTTP_MAX_BODY_BYTES"),
		"largest REST request body in bytes (default 4194304)")
	// TODO(mtls): add -mtls-ca to enable client-cert authentication as a defence-in-depth
	// layer alongside bearer-token introspection. Tracked in the auth roadmap.
	flag.Parse()

	if *healthProbe != "" {
		if err := runHealthProbe(context.Background(), *healthProbe, *healthProbePlaintext); err != nil {
			log.Print(err)
			os.Exit(1)
		}
		return
	}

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
	// Reflection-on-with-auth-on means an unauthenticated peer can list
	// the API surface. The operator opts in by setting -grpc-reflection;
	// we honour that by carving reflection out of the policy map.
	authCfg.AllowUnauthenticatedReflection = cfg.reflection
	// Health probes (container healthchecks, kubelet gRPC probes) carry no
	// token, and the auth layer denies any method it has no policy for. Make
	// Health/Check public only when the operator registers the service.
	if cfg.health {
		authCfg.PublicMethods = append(authCfg.PublicMethods, healthpb.Health_Check_FullMethodName)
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
