package rest_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	zauth "github.com/agile-crypto/zitadel-grpc-auth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	"github.com/agile-crypto/citius-server/internal/auth"
	"github.com/agile-crypto/citius-server/internal/cmd/server"
	"github.com/agile-crypto/citius-server/internal/rest"
)

func catalogPath() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "proto", "standard_algorithms.json")
}

// stubIntrospector maps a bearer token to claims; an unknown token is
// inactive (unauthenticated).
type stubIntrospector map[string]map[string]any

func (s stubIntrospector) Introspect(_ context.Context, token string) (*zauth.Claims, time.Time, error) {
	raw, ok := s[token]
	if !ok {
		return nil, time.Time{}, zauth.ErrUnauthenticated
	}
	c := map[string]any{"active": true}
	for k, v := range raw {
		c[k] = v
	}
	return zauth.NewClaims(c), time.Time{}, nil
}

func strs(v ...string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}

type env struct {
	srv    *httptest.Server
	grpc   *grpc.Server
	conn   *grpc.ClientConn
	client *http.Client
}

type envOpts struct {
	auth     *auth.Config
	services *server.Services
	rest     rest.Options
}

// newEnv builds the real wiring, an in-process grpc.Server with the auth
// options, and the REST handler over a bufconn to it.
func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	ctx := context.Background()

	cfg := auth.Config{}
	if o.auth != nil {
		cfg = *o.auth
	}
	prev := auth.SetEnabledForTest(false)
	t.Cleanup(func() { auth.SetEnabledForTest(prev) })
	authOpts, closer, err := auth.Build(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = closer.Close() })

	services := server.ServedServices()
	if o.services != nil {
		services = *o.services
	}
	fs, err := server.WireFactorySet(ctx, server.Config{CatalogPath: catalogPath()})
	require.NoError(t, err)

	gs := grpc.NewServer(authOpts...)
	require.NoError(t, server.RegisterAll(ctx, gs, server.ServedServices(), fs))
	lis := bufconn.Listen(1 << 20)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	conn, err := rest.DialInProcess(lis)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	h, err := rest.New(conn, services, o.rest)
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{srv: srv, grpc: gs, conn: conn, client: srv.Client()}
}

type resp struct {
	status int
	body   string
	json   map[string]any
}

func (e *env) do(t *testing.T, method, path, body string, hdr ...string) resp {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rd)
	require.NoError(t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
			continue
		}
		req.Header.Set(hdr[i], hdr[i+1])
	}
	return e.send(t, req)
}

func (e *env) send(t *testing.T, req *http.Request) resp {
	t.Helper()
	res, err := e.client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	r := resp{status: res.StatusCode, body: string(b)}
	_ = json.Unmarshal(b, &r.json)
	return r
}

// requireRefusal asserts the whole error body: status, code, message and no
// other keys (no details).
func requireRefusal(t *testing.T, r resp, status, code int, msg string) {
	t.Helper()
	require.Equal(t, status, r.status, r.body)
	require.Equal(t, map[string]any{"code": float64(code), "message": msg}, r.json, r.body)
}

// createPolicy creates a JSON policy over REST that allows templates for the
// key operations listed.
func (e *env) createPolicy(t *testing.T, name string, templates, ops []string, hdr ...string) {
	t.Helper()
	doc, err := json.Marshal(map[string]any{
		"version":            "1",
		"allowed_templates":  templates,
		"allowed_operations": map[string]any{"key_operations": ops},
	})
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{"policyDocument": string(doc)})
	require.NoError(t, err)
	r := e.do(t, http.MethodPost, "/v1/policies/"+name, string(body), hdr...)
	require.Equal(t, http.StatusOK, r.status, r.body)
}

const (
	aeadTemplate = "aes-256-gcm-128-96"
	sigTemplate  = "ecdsa-p256-sha256-der"
)

func (e *env) createAEADKey(t *testing.T, name string, hdr ...string) resp {
	t.Helper()
	return e.do(t, http.MethodPost, "/v1/keys/"+name, `{"policy":"p-aead","templateId":"`+aeadTemplate+
		`","scopeSpec":{"aead":{"scope":"AEAD_SCOPE_STANDARD"}}}`, hdr...)
}
