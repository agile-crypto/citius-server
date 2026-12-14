package rest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	servicespb "github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/auth"
	"github.com/agile-crypto/citius-server/internal/cmd/server"
	"github.com/agile-crypto/citius-server/internal/rest"
)

// Tokens known to the stub introspector.
const (
	tokAdmin  = "Bearer admin"  // every permission, keys and policies "ok-*"
	tokNoPerm = "Bearer noperm" // active, no permissions
)

func authOn() *auth.Config {
	all := make([]string, 0)
	all = append(all, auth.AllPermissions()...)
	return &auth.Config{Enabled: true, Introspector: stubIntrospector{
		"admin": {
			auth.ClaimPermissions:           strs(all...),
			auth.ClaimAllowedKeyPatterns:    strs("ok-*"),
			auth.ClaimAllowedPolicyPatterns: strs("ok-*", "p-*"),
		},
		"noperm": {},
	}}
}

// TC-4 (citius-server#32): auth over REST runs the real interceptor and the
// real AuthorizeKey.
func TestAuth_REST(t *testing.T) {
	e := newEnv(t, envOpts{auth: authOn()})

	r := e.do(t, http.MethodGet, "/v1/templates", "")
	requireRefusal(t, r, 401, 16, r.json["message"].(string))
	r = e.do(t, http.MethodGet, "/v1/templates", "", "Authorization", "Bearer unknown")
	require.Equal(t, 401, r.status, r.body)
	r = e.do(t, http.MethodGet, "/v1/templates", "", "Authorization", tokNoPerm)
	require.Equal(t, 403, r.status, r.body)
	require.Equal(t, float64(7), r.json["code"])
	require.Len(t, r.json, 2)

	require.Equal(t, 200, e.do(t, http.MethodGet, "/v1/templates", "", "Authorization", tokAdmin).status)

	// A key outside the caller's patterns: 403 from AuthorizeKey.
	r = e.do(t, http.MethodGet, "/v1/keys/secret-key", "", "Authorization", tokAdmin)
	require.Equal(t, 403, r.status, r.body)
	require.Equal(t, float64(7), r.json["code"])

	// A permitted key call end to end.
	e.createPolicy(t, "p-aead", []string{aeadTemplate}, []string{"create_key", "encrypt", "decrypt"}, "Authorization", tokAdmin)
	r = e.createAEADKey(t, "ok-k1", "Authorization", tokAdmin)
	require.Equal(t, 200, r.status, r.body)
	r = e.do(t, http.MethodPost, "/v1/encrypt/ok-k1", `{"plaintext":"aGk=","aeadParams":{}}`, "Authorization", tokAdmin)
	require.Equal(t, 200, r.status, r.body)
}

// TC-3: the outcomes only the interceptors produce disappear when a mux is
// built with Register*HandlerServer. This is the negative control for the
// ban on handler servers (ADR 0001); only a _test.go file may do this.
func TestAuth_DirectHandlerBypassFails(t *testing.T) {
	ctx := context.Background()
	gw := newEnv(t, envOpts{auth: authOn()})

	// Same wiring, handlers registered straight on a gateway mux.
	th, err := server.NewTestableServer(ctx, server.Config{CatalogPath: catalogPath()})
	require.NoError(t, err)
	mux := runtime.NewServeMux()
	require.NoError(t, servicespb.RegisterAlgorithmDiscoveryServiceHandlerServer(ctx, mux, th.DiscoveryHandler))
	require.NoError(t, servicespb.RegisterCryptoServiceHandlerServer(ctx, mux, th.CryptoHandler))
	direct := httptest.NewServer(mux)
	t.Cleanup(direct.Close)
	d := &env{srv: direct, client: direct.Client()}
	// newEnv's auth.Build left auth on; the direct handlers see that too.

	require.Equal(t, 401, gw.do(t, http.MethodGet, "/v1/templates", "").status)
	require.Equal(t, 200, d.do(t, http.MethodGet, "/v1/templates", "").status)

	require.Equal(t, 403, gw.do(t, http.MethodGet, "/v1/templates", "", "Authorization", tokNoPerm).status)
	require.Equal(t, 200, d.do(t, http.MethodGet, "/v1/templates", "", "Authorization", tokNoPerm).status)

	require.Equal(t, 401, gw.do(t, http.MethodPost, "/v1/sign/ok-k", `{"input":"AA=="}`).status)
	// Defence in depth (D-11): AuthorizeKey still refuses with no claims.
	require.Equal(t, 403, d.do(t, http.MethodPost, "/v1/sign/ok-k", `{"input":"AA=="}`).status)
}

// TC-15: the Host check when auth is off on a TCP listener.
func TestHostCheck_AuthOff(t *testing.T) {
	// The handler is built for port P; the test server listens elsewhere, so
	// requests carry an explicit Host.
	const port = "50080"
	e := newEnv(t, envOpts{rest: rest.Options{HostCheckPort: port}})
	get := func(host string) resp {
		req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/v1/templates", nil)
		require.NoError(t, err)
		req.Host = host
		return e.send(t, req)
	}
	for _, h := range []string{"localhost:" + port, "127.0.0.1:" + port, "[::1]:" + port, "LOCALHOST:" + port} {
		require.Equal(t, 200, get(h).status, h)
	}
	for _, h := range []string{"evil.example:" + port, "localhost", "localhost:50081", "127.0.0.2:" + port} {
		requireRefusal(t, get(h), 403, 7, "host not allowed")
	}

	// Unix listener, allow-remote, or auth on: no check (main leaves
	// HostCheckPort empty).
	off := newEnv(t, envOpts{})
	req, err := http.NewRequest(http.MethodGet, off.srv.URL+"/v1/templates", nil)
	require.NoError(t, err)
	req.Host = "evil.example"
	require.Equal(t, 200, off.send(t, req).status)
}
