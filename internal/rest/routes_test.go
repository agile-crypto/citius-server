package rest_test

import (
	"context"
	"net/http"
	"testing"

	messagespb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	servicespb "github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TC-1 (citius-server#32): a route of every served service answers; routes of
// services that are not served are 404.
func TestRoutes_OnlyServedServices(t *testing.T) {
	e := newEnv(t, envOpts{})

	for _, path := range []string{"/v1/templates", "/v1/scopes", "/v1/providers", "/v1/keys"} {
		r := e.do(t, http.MethodGet, path, "")
		require.Equal(t, http.StatusOK, r.status, path+": "+r.body)
	}
	// Crypto and CryptoPolicy reach their handlers: the answer is the
	// domain's, not the routing refusal.
	routing404 := map[string]any{"code": float64(5), "message": "not found"}
	r := e.do(t, http.MethodPost, "/v1/sign/missing", `{"input":"AA=="}`)
	require.NotEqual(t, routing404, r.json, r.body)
	require.NotEqual(t, http.StatusMethodNotAllowed, r.status, r.body)
	r = e.do(t, http.MethodGet, "/v1/policies/missing", "")
	require.NotEqual(t, routing404, r.json, r.body)
	require.NotEqual(t, http.StatusMethodNotAllowed, r.status, r.body)

	// KeyEstablishment and Streaming are not served.
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/keys/k/wrap", `{}`), 404, 5, "not found")
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/sign/init/k", `{}`), 404, 5, "not found")
}

// TC-11: one error body for domain, non-domain, routing and stub errors.
func TestErrorBody(t *testing.T) {
	e := newEnv(t, envOpts{})

	// A domain NotFound keeps the code and exactly the message gRPC gives.
	_, gerr := servicespb.NewKeyManagementServiceClient(e.conn).ReadKey(context.Background(),
		&messagespb.ReadKeyRequest{Name: "nope"})
	gst := status.Convert(gerr)
	require.Equal(t, codes.NotFound, gst.Code())
	requireRefusal(t, e.do(t, http.MethodGet, "/v1/keys/nope", ""), 404, 5, gst.Message())

	requireRefusal(t, e.do(t, http.MethodGet, "/v1/nothing-here", ""), 404, 5, "not found")
	requireRefusal(t, e.do(t, http.MethodGet, "/v1/sign/k", ""), 405, 12, "method not allowed")

	// A stub RPC: ListCryptoPolicies stays Unimplemented.
	r := e.do(t, http.MethodGet, "/v1/policies", "")
	require.Equal(t, http.StatusNotImplemented, r.status, r.body)
	require.Equal(t, float64(12), r.json["code"])
	require.Len(t, r.json, 2, r.body)
}

// TC-20: what POST /v1/verify/publickey reaches at the pinned citius-api-go
// v0.3.0 is pinned as is, and a key name with "/" is 404.
func TestRouteClash_And_SlashInName(t *testing.T) {
	e := newEnv(t, envOpts{})

	// v0.3.0 has no VerifyWithPublicKey route, so "publickey" is a key name
	// for Verify; no such key exists.
	r := e.do(t, http.MethodPost, "/v1/verify/publickey", `{"input":"AA==","signature":"AA=="}`)
	require.Equal(t, http.StatusNotFound, r.status, r.body)
	require.Equal(t, float64(5), r.json["code"])
	require.NotEqual(t, "not found", r.json["message"], "should be the domain NotFound, not the routing one")

	requireRefusal(t, e.do(t, http.MethodGet, "/v1/keys/a/b", ""), 404, 5, "not found")
	requireRefusal(t, e.do(t, http.MethodGet, "/v1/keys/a%2Fb", ""), 404, 5, "not found")
}
