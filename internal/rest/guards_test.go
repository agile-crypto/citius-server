package rest_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/agile-crypto/citius-server/internal/rest"
)

// TC-6 (citius-server#32): an unknown field or malformed JSON is 400
// {3, "invalid request body"}, and the input is not echoed.
func TestRejectUnknownBodyField(t *testing.T) {
	e := newEnv(t, envOpts{})
	r := e.do(t, http.MethodPost, encPath, `{"plaintext":"AA==","sneakyField":1}`)
	requireRefusal(t, r, 400, 3, "invalid request body")
	require.NotContains(t, r.body, "sneaky")

	r = e.do(t, http.MethodPost, encPath, `{"plaintext":`)
	requireRefusal(t, r, 400, 3, "invalid request body")

	r = e.do(t, http.MethodPost, encPath, `{"plaintext":"not base64 echo!"}`)
	requireRefusal(t, r, 400, 3, "invalid request body")
	require.NotContains(t, r.body, "echo")

	requireReached(t, e.do(t, http.MethodPost, encPath, `{"plaintext":"AA=="}`))
}

// encPath is Encrypt on a key that does not exist: a request that passes
// every guard reaches the handler and gets the domain NotFound.
const encPath = "/v1/encrypt/no-such-key"

func requireReached(t *testing.T, r resp) {
	t.Helper()
	requireRefusal(t, r, 404, 5, "")
}

// TC-7: query parameters follow the allow-list.
func TestQueryParams(t *testing.T) {
	e := newEnv(t, envOpts{})
	q := func(path string) resp { return e.do(t, http.MethodGet, path, "") }

	requireRefusal(t, q("/v1/keys?foo=1"), 400, 3, "invalid query parameter")
	requireRefusal(t, q("/v1/keys?page_size=abc"), 400, 3, "invalid query parameter")
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/sign/k?x=1", `{"input":"AA=="}`), 400, 3, "invalid query parameter")
	// A body:"*" route takes no query parameter at all, even a real field.
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/random/generate?num_bytes=4", `{"numBytes":16}`),
		400, 3, "invalid query parameter")
	// A field bound to the path is not a query parameter either.
	requireRefusal(t, q("/v1/keys/k?name=other"), 400, 3, "invalid query parameter")

	require.Equal(t, 200, q("/v1/keys?page_size=10").status)
	require.Equal(t, 200, q("/v1/keys?pageSize=10").status)
	require.Equal(t, 200, q("/v1/templates?scope_spec.aead.scope=AEAD_SCOPE_STANDARD").status)
	require.Equal(t, 200, q("/v1/templates?scopeSpec.aead.scope=AEAD_SCOPE_STANDARD").status)
	requireRefusal(t, q("/v1/templates?scope_spec.nope=1"), 400, 3, "invalid query parameter")
	requireRefusal(t, q("/v1/templates?scope_spec.aead.scope=NOT_A_SCOPE"), 400, 3, "invalid query parameter")
}

// TC-8: a body value for a path variable that differs from the path is 400.
func TestPathBodyNameMismatch(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.createPolicy(t, "p-aead", []string{aeadTemplate}, []string{"create_key", "encrypt", "decrypt"})
	key := `"policy":"p-aead","templateId":"` + aeadTemplate + `","scopeSpec":{"aead":{"scope":"AEAD_SCOPE_STANDARD"}}`

	requireRefusal(t, e.do(t, http.MethodPost, "/v1/keys/a", `{"name":"b",`+key+`}`), 400, 3, "name in path and body differ")
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/sign/a", `{"keyName":"b","input":"AA=="}`), 400, 3, "name in path and body differ")
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/sign/a", `{"key_name":"b","input":"AA=="}`), 400, 3, "name in path and body differ")
	requireRefusal(t, e.do(t, http.MethodPost, "/v1/sign/a", `{"key_name":7,"input":"AA=="}`), 400, 3, "name in path and body differ")
	// Nested path variable: instance.instance_id.
	requireRefusal(t, e.do(t, http.MethodPut, "/v1/provider-instances/i1", `{"instance":{"instanceId":"i2"}}`),
		400, 3, "name in path and body differ")

	require.Equal(t, 200, e.do(t, http.MethodPost, "/v1/keys/same", `{"name":"same",`+key+`}`).status)
	require.Equal(t, 200, e.do(t, http.MethodPost, "/v1/keys/noname", `{`+key+`}`).status)
}

// TC-9: a body needs Content-Type application/json; an empty body needs none.
func TestContentType(t *testing.T) {
	e := newEnv(t, envOpts{})
	post := func(ct, body string) resp {
		req, err := http.NewRequest(http.MethodPost, e.srv.URL+encPath, strings.NewReader(body))
		require.NoError(t, err)
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		return e.send(t, req)
	}
	requireRefusal(t, post("text/plain", `{"plaintext":"AA=="}`), 415, 3, "content type must be application/json")
	requireRefusal(t, post("", `{"plaintext":"AA=="}`), 415, 3, "content type must be application/json")
	requireRefusal(t, post("application/jsonx", `{"plaintext":"AA=="}`), 415, 3, "content type must be application/json")
	requireReached(t, post("application/json; charset=utf-8", `{"plaintext":"AA=="}`))

	// Content-Length: 0 and no content type is read as {} and reaches the
	// server. At citius-server main GenerateRandom is still a stub, so what
	// it reaches is its 501 (the plan expected 200 from a real handler).
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/random/generate", http.NoBody)
	require.NoError(t, err)
	requireRefusal(t, e.send(t, req), 501, 12, "method GenerateRandom not implemented")
	// Encrypt with an empty body is refused by the handler's own validation
	// (empty message), not by a transport refusal.
	r := post("", "")
	require.Equal(t, 400, r.status, r.body)
	require.Equal(t, float64(3), r.json["code"])
	require.NotContains(t, []any{"invalid request body", "content type must be application/json"}, r.json["message"])

	// A GET with no body needs no content type.
	require.Equal(t, 200, e.do(t, http.MethodGet, "/v1/keys", "").status)
}

// TC-10: bodies over the limit are 413, announced or streamed.
func TestBodyLimit(t *testing.T) {
	e := newEnv(t, envOpts{})
	big := `{"plaintext":"` + strings.Repeat("A", int(rest.DefaultMaxBodyBytes)) + `"}`
	requireRefusal(t, e.do(t, http.MethodPost, encPath, big), 413, 8, "request body too large")

	// Chunked: no Content-Length, the limit is found while reading.
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+encPath,
		io.MultiReader(strings.NewReader(big)))
	require.NoError(t, err)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	requireRefusal(t, e.send(t, req), 413, 8, "request body too large")

	// The configured limit is honoured, and a body at the limit passes.
	small := newEnv(t, envOpts{rest: rest.Options{MaxBodyBytes: 64}})
	at := `{"plaintext":"AA=="}` + strings.Repeat(" ", 64-len(`{"plaintext":"AA=="}`))
	require.Len(t, at, 64)
	requireReached(t, small.do(t, http.MethodPost, encPath, at))
	requireRefusal(t, small.do(t, http.MethodPost, encPath, at+" "), 413, 8, "request body too large")

	req, err = http.NewRequest(http.MethodPost, small.srv.URL+encPath,
		io.MultiReader(bytes.NewReader([]byte(at+" "))))
	require.NoError(t, err)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	requireRefusal(t, small.send(t, req), 413, 8, "request body too large")
}

// TC-16: protojson with EmitUnpopulated; both input spellings accepted.
func TestJSON_EmitUnpopulated(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.createPolicy(t, "p-sig", []string{sigTemplate}, []string{"create_key", "sign", "verify"})
	r := e.do(t, http.MethodPost, "/v1/keys/s1", `{"policy":"p-sig","template_id":"`+sigTemplate+
		`","scope_spec":{"signature":{"scope":"SIGNATURE_SCOPE_STANDARD"}}}`)
	require.Equal(t, 200, r.status, r.body)
	require.Contains(t, r.json, "keyMetadata", "output is camelCase")

	sig := e.do(t, http.MethodPost, "/v1/sign/s1", `{"input":"aGVsbG8=","noContext":{}}`)
	require.Equal(t, 200, sig.status, sig.body)

	// A wrong signature: "valid": false is in the body.
	r = e.do(t, http.MethodPost, "/v1/verify/s1", `{"input":"b3RoZXI=","signature":"`+sig.json["signature"].(string)+`","noContext":{}}`)
	require.Equal(t, 200, r.status, r.body)
	v, ok := r.json["valid"]
	require.True(t, ok, r.body)
	require.Equal(t, false, v)
}
