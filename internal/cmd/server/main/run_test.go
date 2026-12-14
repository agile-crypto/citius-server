package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	zauth "github.com/agile-crypto/zitadel-grpc-auth"
	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/auth"
)

func testCatalog() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "..", "..", "proto", "standard_algorithms.json")
}

// selfSigned writes a cert and key for 127.0.0.1 and localhost.
func selfSigned(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "citius-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	kb, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600))
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

type stubIntro struct{}

func (stubIntro) Introspect(_ context.Context, token string) (*zauth.Claims, time.Time, error) {
	if token != "good" {
		return nil, time.Time{}, zauth.ErrUnauthenticated
	}
	return zauth.NewClaims(map[string]any{
		"active":              true,
		auth.ClaimPermissions: []any{auth.PermDiscoveryRead},
	}), time.Time{}, nil
}

type running struct {
	grpcAddr, httpAddr net.Addr
	done               chan error
	cancel             context.CancelFunc
	events             *[]string
	mu                 *sync.Mutex
}

// start runs the server in the background until ready, and stops it at the
// end of the test.
func start(t *testing.T, cfg runConfig) *running {
	t.Helper()
	prev := auth.SetEnabledForTest(false)
	t.Cleanup(func() { auth.SetEnabledForTest(prev) })
	if cfg.catalog == "" {
		cfg.catalog = testCatalog()
	}
	if cfg.addr == "" {
		cfg.addr = "127.0.0.1:0"
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{done: make(chan error, 1), cancel: cancel, events: &[]string{}, mu: &sync.Mutex{}}
	ready := make(chan struct{})
	h := &hooks{
		ready: func(g, hh net.Addr) { r.grpcAddr, r.httpAddr = g, hh; close(ready) },
		event: func(s string) { r.mu.Lock(); *r.events = append(*r.events, s); r.mu.Unlock() },
	}
	go func() { r.done <- run(ctx, cfg, log.New(io.Discard, "", 0), h) }()
	select {
	case <-ready:
	case err := <-r.done:
		cancel()
		t.Fatalf("run ended before ready: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("server not ready")
	}
	t.Cleanup(func() { r.stop(t) })
	return r
}

func (r *running) stop(t *testing.T) []string {
	t.Helper()
	r.cancel()
	select {
	case err := <-r.done:
		r.done <- nil // later stop calls return at once
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not stop")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), *r.events...)
}

func get(t *testing.T, c *http.Client, url, token string) (int, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode, nil
}

func tlsClient(pool *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
}

// TC-17 (citius-server#32): the TLS rules for REST.
func TestTLSForREST(t *testing.T) {
	certFile, keyFile, pool := selfSigned(t)
	plain := &http.Client{Timeout: 10 * time.Second}
	authOn := auth.Config{Enabled: true, Introspector: stubIntro{}}

	// Auth on, no cert: start fails.
	err := run(context.Background(), runConfig{addr: "127.0.0.1:0", httpAddr: "127.0.0.1:0", auth: authOn, catalog: testCatalog()},
		log.New(io.Discard, "", 0), nil)
	require.ErrorContains(t, err, "requires -tls-cert")

	for _, tc := range []struct {
		name string
		auth auth.Config
	}{{"auth on", authOn}, {"auth off", auth.Config{}}} {
		t.Run(tc.name+" with cert", func(t *testing.T) {
			r := start(t, runConfig{httpAddr: "127.0.0.1:0", tlsCert: certFile, tlsKey: keyFile, auth: tc.auth})
			url := "https://" + r.httpAddr.String() + "/v1/templates"
			st, err := get(t, tlsClient(pool), url, "good")
			require.NoError(t, err)
			require.Equal(t, 200, st)
			// Plain HTTP to the TLS port: refused, never an API answer.
			st, err = get(t, plain, "http://"+r.httpAddr.String()+"/v1/templates", "good")
			if err == nil {
				require.Equal(t, http.StatusBadRequest, st, "Go's 'HTTP request to an HTTPS server'")
			}
		})
	}

	t.Run("auth off without cert", func(t *testing.T) {
		r := start(t, runConfig{httpAddr: "127.0.0.1:0"})
		st, err := get(t, plain, "http://"+r.httpAddr.String()+"/v1/templates", "")
		require.NoError(t, err)
		require.Equal(t, 200, st)
	})
}

// TC-22: auth on, TLS set, the real main wiring over HTTPS. The in-process
// server enforces auth although the external one has grpc.Creds.
func TestREST_AuthOnWithTLS_InProcess(t *testing.T) {
	certFile, keyFile, pool := selfSigned(t)
	r := start(t, runConfig{httpAddr: "127.0.0.1:0", tlsCert: certFile, tlsKey: keyFile,
		auth: auth.Config{Enabled: true, Introspector: stubIntro{}}})
	c := tlsClient(pool)
	url := "https://" + r.httpAddr.String() + "/v1/templates"
	st, err := get(t, c, url, "")
	require.NoError(t, err)
	require.Equal(t, 401, st)
	st, err = get(t, c, url, "bad")
	require.NoError(t, err)
	require.Equal(t, 401, st)
	st, err = get(t, c, url, "good")
	require.NoError(t, err)
	require.Equal(t, 200, st)
}

// TC-18: an HTTP bind failure ends the run with an error; shutdown stops
// HTTP before both gRPC servers. Without -http-addr no HTTP port opens.
func TestLifecycle(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = taken.Close() })
	prev := auth.SetEnabledForTest(false)
	t.Cleanup(func() { auth.SetEnabledForTest(prev) })
	err = run(context.Background(), runConfig{addr: "127.0.0.1:0", httpAddr: taken.Addr().String(), catalog: testCatalog()},
		log.New(io.Discard, "", 0), nil)
	require.ErrorContains(t, err, "failed to listen")

	r := start(t, runConfig{httpAddr: "127.0.0.1:0"})
	require.Equal(t, []string{"http stopped", "grpc stopped", "in-process grpc stopped"}, r.stop(t))

	noHTTP := start(t, runConfig{})
	require.Nil(t, noHTTP.httpAddr)
	require.Equal(t, []string{"grpc stopped"}, noHTTP.stop(t))
}

// TC-12 at run level: with auth off, a wide REST bind fails before any
// listener opens; allow-remote lets it start and logs the warning.
func TestRun_AuthOffWideBind(t *testing.T) {
	prev := auth.SetEnabledForTest(false)
	t.Cleanup(func() { auth.SetEnabledForTest(prev) })
	err := run(context.Background(), runConfig{addr: "127.0.0.1:0", httpAddr: "0.0.0.0:0", catalog: testCatalog()},
		log.New(io.Discard, "", 0), nil)
	require.ErrorContains(t, err, "not loopback")
	err = run(context.Background(), runConfig{addr: ":0", catalog: testCatalog()}, log.New(io.Discard, "", 0), nil)
	require.ErrorContains(t, err, "not loopback")

	var buf bytes.Buffer
	var mu sync.Mutex
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, runConfig{addr: "0.0.0.0:0", httpAddr: "0.0.0.0:0", allowRemote: true, catalog: testCatalog()},
			log.New(&lockedWriter{w: &buf, mu: &mu}, "", 0),
			&hooks{ready: func(net.Addr, net.Addr) { cancel() }})
	}()
	require.NoError(t, <-done)
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, buf.String(), "DNS-rebinding")
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
