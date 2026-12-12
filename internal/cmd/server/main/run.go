package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/test/bufconn"

	"github.com/agile-crypto/citius-server/internal/auth"
	"github.com/agile-crypto/citius-server/internal/cmd/server"
	"github.com/agile-crypto/citius-server/internal/rest"
)

// runConfig is everything run needs; main fills it from flags and env.
type runConfig struct {
	addr             string
	httpAddr         string
	httpMaxBodyBytes int64
	catalog          string
	tlsCert          string
	tlsKey           string
	fipsConfig       string
	reflection       bool
	health           bool
	allowRemote      bool
	auth             auth.Config
}

// hooks lets tests observe the lifecycle. All fields are optional.
type hooks struct {
	// ready is called once every listener is bound, with their addresses.
	ready func(grpcAddr, httpAddr net.Addr)
	// event is called with "http stopped", "grpc stopped" and
	// "in-process grpc stopped" as shutdown proceeds.
	event func(string)
}

const inProcessBufSize = 1 << 20

// newGRPCServer is the only place outside tests that calls grpc.NewServer
// (D-12), so the external and in-process servers get the same auth options:
// one enforcer, one introspection cache (risk R-7).
func newGRPCServer(authOpts []grpc.ServerOption, extra ...grpc.ServerOption) *grpc.Server {
	opts := make([]grpc.ServerOption, 0, len(authOpts)+len(extra))
	opts = append(opts, authOpts...)
	opts = append(opts, extra...)
	return grpc.NewServer(opts...)
}

// run starts the servers and blocks until ctx ends or a listener fails. A
// listener failure is returned, so main exits non-zero (D-7).
//
//nolint:cyclop,gocognit // linear startup sequence; each step is a guard
func run(ctx context.Context, cfg runConfig, logger *log.Logger, h *hooks) error {
	if h == nil {
		h = &hooks{}
	}
	event := func(s string) {
		if h.event != nil {
			h.event(s)
		}
	}

	// Hard guard: bearer-token auth on plaintext is a credential-leak
	// vector. Require TLS whenever auth is enabled, for both transports.
	useTLS := cfg.tlsCert != "" && cfg.tlsKey != ""
	if cfg.auth.Enabled && !useTLS {
		return errors.New("AUTH_ENABLED=true requires -tls-cert and -tls-key (or TLS_CERT_FILE/TLS_KEY_FILE env)")
	}
	policy := listenPolicy{authEnabled: cfg.auth.Enabled, allowRemote: cfg.allowRemote}
	// Check both binds before any work, so a bad address fails fast.
	if err := policy.checkBind(cfg.addr); err != nil {
		return err
	}
	if cfg.httpAddr != "" {
		if err := policy.checkBind(cfg.httpAddr); err != nil {
			return err
		}
	}
	policy.logWarning(logger)

	// Reflection-on-with-auth-on means an unauthenticated peer can list
	// the API surface. The operator opts in by setting -grpc-reflection;
	// we honour that by carving reflection out of the policy map.
	authCfg := cfg.auth
	authCfg.AllowUnauthenticatedReflection = cfg.reflection
	authOpts, authCloser, err := auth.Build(authCfg)
	if err != nil {
		return fmt.Errorf("auth build: %w", err)
	}
	defer func() {
		if authCloser != nil {
			if cerr := authCloser.Close(); cerr != nil {
				logger.Printf("auth closer: %v", cerr)
			}
		}
	}()

	var extra []grpc.ServerOption
	var tlsCfg *tls.Config
	if useTLS {
		cert, certErr := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
		if certErr != nil {
			return fmt.Errorf("load tls credentials: %w", certErr)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		extra = append(extra, grpc.Creds(credentials.NewTLS(tlsCfg)))
		logger.Printf("TLS enabled (cert=%s)", cfg.tlsCert) //nolint:gosec // cert path from operator-controlled flag
	}

	factorySet, err := server.WireFactorySet(ctx, server.Config{
		CatalogPath:    cfg.catalog,
		FIPSConfigPath: cfg.fipsConfig,
	})
	if err != nil {
		return fmt.Errorf("wiring failed: %w", err)
	}
	services := server.ServedServices()

	external := newGRPCServer(authOpts, extra...)
	if err = server.RegisterAll(ctx, external, services, factorySet); err != nil {
		return fmt.Errorf("failed to register all services: %w", err)
	}
	if cfg.reflection {
		reflection.Register(external)
		logger.Println("gRPC reflection registered")
	}
	if cfg.health {
		registerHealthServer(external)
	}

	grpcLis, err := policy.listen(cfg.addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", cfg.addr, err)
	}
	defer grpcLis.Close()

	var (
		inProcess *grpc.Server
		bufLis    *bufconn.Listener
		httpSrv   *http.Server
		httpLis   net.Listener
	)
	if cfg.httpAddr != "" {
		// No Creds: the bufconn never leaves the process. Same auth options
		// and the same services as the external server.
		inProcess = newGRPCServer(authOpts)
		if err := server.RegisterAll(ctx, inProcess, services, factorySet); err != nil {
			return fmt.Errorf("failed to register in-process services: %w", err)
		}
		bufLis = bufconn.Listen(inProcessBufSize)
		conn, err := rest.DialInProcess(bufLis)
		if err != nil {
			return fmt.Errorf("dial in-process gRPC: %w", err)
		}
		defer conn.Close()

		httpLis, err = policy.listen(cfg.httpAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", cfg.httpAddr, err)
		}
		defer httpLis.Close()

		opts := rest.Options{MaxBodyBytes: cfg.httpMaxBodyBytes}
		if tcp, ok := httpLis.Addr().(*net.TCPAddr); ok && !policy.hostCheckOff() {
			opts.HostCheckPort = fmt.Sprint(tcp.Port)
		}
		handler, err := rest.New(conn, services, opts)
		if err != nil {
			return fmt.Errorf("build REST handler: %w", err)
		}
		httpSrv = rest.NewHTTPServer(handler)
		httpSrv.ErrorLog = logger
		if tlsCfg != nil {
			// Same certificate as gRPC; ServeTLS below. A plain-HTTP request
			// on this port gets Go's 400 and no API response.
			httpSrv.TLSConfig = tlsCfg.Clone()
		}
	}

	var httpAddr net.Addr
	if httpLis != nil {
		httpAddr = httpLis.Addr()
	}
	logger.Printf("CaaS gRPC server listening on %s (auth_enabled=%t)", grpcLis.Addr(), cfg.auth.Enabled)
	if httpAddr != nil {
		logger.Printf("CaaS REST server listening on %s (tls=%t)", httpAddr, tlsCfg != nil)
	}
	if h.ready != nil {
		h.ready(grpcLis.Addr(), httpAddr)
	}

	g, gctx := errgroup.WithContext(ctx)
	// serveGRPC treats ErrServerStopped as clean only once shutdown has
	// begun: GracefulStop can win the race against a Serve not yet started.
	serveGRPC := func(name string, s *grpc.Server, lis net.Listener) func() error {
		return func() error {
			err := s.Serve(lis)
			if err == nil || isStoppedDuringShutdown(gctx, err) {
				return nil
			}
			return fmt.Errorf("serve %s: %w", name, err)
		}
	}
	g.Go(serveGRPC("gRPC", external, grpcLis))
	if inProcess != nil {
		g.Go(serveGRPC("in-process gRPC", inProcess, bufLis))
		g.Go(func() error {
			serve := func() error { return httpSrv.Serve(httpLis) }
			if httpSrv.TLSConfig != nil {
				serve = func() error { return httpSrv.ServeTLS(httpLis, "", "") }
			}
			if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve REST: %w", err)
			}
			return nil
		})
	}
	g.Go(func() error {
		<-gctx.Done()
		logger.Println("shutting down...")
		if httpSrv != nil {
			sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := httpSrv.Shutdown(sctx); err != nil {
				logger.Printf("REST shutdown: %v", err)
				_ = httpSrv.Close()
			}
			cancel()
			event("http stopped")
		}
		external.GracefulStop()
		event("grpc stopped")
		if inProcess != nil {
			inProcess.GracefulStop()
			event("in-process grpc stopped")
		}
		return nil
	})
	return g.Wait()
}

// isStoppedDuringShutdown reports whether err is grpc.ErrServerStopped from
// a Serve that GracefulStop beat to the listener after shutdown began.
func isStoppedDuringShutdown(ctx context.Context, err error) bool {
	return errors.Is(err, grpc.ErrServerStopped) && ctx.Err() != nil
}

// registerHealthServer registers the gRPC health service and sets the initial
// status to SERVING for all services. This allows clients to check the health
// of the server.
func registerHealthServer(srv *grpc.Server) {
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(srv, healthServer)
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
}
