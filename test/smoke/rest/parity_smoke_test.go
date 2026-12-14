// Package rest_test checks that REST and gRPC give the same results through
// the real wiring (citius-server#32, TC-19).
package rest_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"testing"

	messagespb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	servicespb "github.com/agile-crypto/citius-api-go/gen/go/services"
	typespb "github.com/agile-crypto/citius-api-go/gen/go/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/agile-crypto/citius-server/internal/cmd/server"
	"github.com/agile-crypto/citius-server/internal/rest"
)

func catalogPath() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "..", "proto", "standard_algorithms.json")
}

type stack struct {
	url  string
	keys servicespb.KeyManagementServiceClient
	cry  servicespb.CryptoServiceClient
	pol  servicespb.CryptoPolicyServiceClient
}

// newStack serves the real wiring on one gRPC server. REST reaches it over
// the in-process connection, and gRPC clients use a second, separate conn
// to the same server, as an external client would.
func newStack(t *testing.T) *stack {
	t.Helper()
	ctx := context.Background()
	fs, err := server.WireFactorySet(ctx, server.Config{CatalogPath: catalogPath()})
	require.NoError(t, err)
	gs := grpc.NewServer()
	require.NoError(t, server.RegisterAll(ctx, gs, server.ServedServices(), fs))
	lis := bufconn.Listen(1 << 20)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	restConn, err := rest.DialInProcess(lis)
	require.NoError(t, err)
	t.Cleanup(func() { _ = restConn.Close() })
	h, err := rest.New(restConn, server.ServedServices(), rest.Options{})
	require.NoError(t, err)
	hs := httptest.NewServer(h)
	t.Cleanup(hs.Close)

	gc, err := grpc.NewClient("passthrough:///grpc-client",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = gc.Close() })
	return &stack{
		url:  hs.URL,
		keys: servicespb.NewKeyManagementServiceClient(gc),
		cry:  servicespb.NewCryptoServiceClient(gc),
		pol:  servicespb.NewCryptoPolicyServiceClient(gc),
	}
}

// post sends req as protojson and decodes the 200 response into out.
func (s *stack) post(t *testing.T, path string, req, out proto.Message) {
	t.Helper()
	b, err := protojson.Marshal(req)
	require.NoError(t, err)
	res, err := http.Post(s.url+path, "application/json", bytes.NewReader(b)) //nolint:noctx // test
	require.NoError(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode, string(body))
	require.NoError(t, protojson.Unmarshal(body, out))
}

func (s *stack) policy(t *testing.T, name string, templates, ops []string) {
	t.Helper()
	doc, err := json.Marshal(map[string]any{
		"version": "1", "allowed_templates": templates,
		"allowed_operations": map[string]any{"key_operations": ops},
	})
	require.NoError(t, err)
	_, err = s.pol.CreateCryptoPolicy(context.Background(),
		&messagespb.CreateCryptoPolicyRequest{Name: name, PolicyDocument: string(doc)})
	require.NoError(t, err)
}

func aeadSpec() *typespb.ScopeSpecification {
	return &typespb.ScopeSpecification{ScopeSpec: &typespb.ScopeSpecification_Aead{
		Aead: &typespb.AeadScopeSpec{Scope: typespb.AeadScope_AEAD_SCOPE_STANDARD}}}
}

func sigSpec() *typespb.ScopeSpecification {
	return &typespb.ScopeSpecification{ScopeSpec: &typespb.ScopeSpecification_Signature{
		Signature: &typespb.SignatureScopeSpec{Scope: typespb.SignatureScope_SIGNATURE_SCOPE_STANDARD}}}
}

// TestParity_CreateKey_SignVerify_EncryptDecrypt is TC-19.
func TestParity_CreateKey_SignVerify_EncryptDecrypt(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	const aead, sig = "aes-256-gcm-128-96", "ecdsa-p256-sha256-der"
	s.policy(t, "p", []string{aead, sig}, []string{"create_key", "encrypt", "decrypt", "sign", "verify"})

	// CreateKey over REST and gRPC give the same metadata, apart from the
	// name and the per-key identity and times.
	for _, tc := range []struct {
		tmpl string
		spec *typespb.ScopeSpecification
	}{{aead, aeadSpec()}, {sig, sigSpec()}} {
		tmpl := tc.tmpl
		var viaREST messagespb.CreateKeyResponse
		s.post(t, "/v1/keys/rest-"+tmpl, &messagespb.CreateKeyRequest{
			Policy: "p", TemplateId: &tmpl, ScopeSpec: tc.spec}, &viaREST)
		viaGRPC, err := s.keys.CreateKey(ctx, &messagespb.CreateKeyRequest{
			Name: "grpc-" + tmpl, Policy: "p", TemplateId: &tmpl, ScopeSpec: tc.spec})
		require.NoError(t, err)
		require.True(t, viaREST.GetSuccess())
		require.Equal(t, "rest-"+tmpl, viaREST.GetKeyMetadata().GetName())
		// Not vacuous: what is compared carries the template, scope, policy
		// and provider.
		c := comparable(&viaREST).GetKeyMetadata()
		require.Equal(t, tmpl, c.GetTemplateId())
		require.Equal(t, "p", c.GetPolicy())
		require.NotEmpty(t, c.GetProvider())
		require.NotNil(t, c.GetScopeSpec())
		require.True(t, proto.Equal(comparable(viaGRPC), comparable(&viaREST)),
			"REST %v\ngRPC %v", comparable(&viaREST), comparable(viaGRPC))
	}

	msg := []byte("parity over two transports")

	// A REST signature verifies over gRPC, and a gRPC signature over REST.
	var rs messagespb.SignResponse
	s.post(t, "/v1/sign/rest-"+sig, &messagespb.SignRequest{Input: msg,
		ScopeParams: &messagespb.SignRequest_NoContext{NoContext: &typespb.NoParams{}}}, &rs)
	gv, err := s.cry.Verify(ctx, &messagespb.VerifyRequest{KeyName: "rest-" + sig, Input: msg, Signature: rs.GetSignature(),
		ScopeParams: &messagespb.VerifyRequest_NoContext{NoContext: &typespb.NoParams{}}})
	require.NoError(t, err)
	require.True(t, gv.GetValid())

	gs, err := s.cry.Sign(ctx, &messagespb.SignRequest{KeyName: "grpc-" + sig, Input: msg,
		ScopeParams: &messagespb.SignRequest_NoContext{NoContext: &typespb.NoParams{}}})
	require.NoError(t, err)
	var rv messagespb.VerifyResponse
	s.post(t, "/v1/verify/grpc-"+sig, &messagespb.VerifyRequest{Input: msg, Signature: gs.GetSignature(),
		ScopeParams: &messagespb.VerifyRequest_NoContext{NoContext: &typespb.NoParams{}}}, &rv)
	require.True(t, rv.GetValid())
	// And a tampered message is invalid on both.
	s.post(t, "/v1/verify/grpc-"+sig, &messagespb.VerifyRequest{Input: []byte("other"), Signature: gs.GetSignature(),
		ScopeParams: &messagespb.VerifyRequest_NoContext{NoContext: &typespb.NoParams{}}}, &rv)
	require.False(t, rv.GetValid())

	// A REST ciphertext decrypts over gRPC, and back.
	var re messagespb.EncryptResponse
	s.post(t, "/v1/encrypt/rest-"+aead, &messagespb.EncryptRequest{Plaintext: msg,
		ScopeParams: &messagespb.EncryptRequest_AeadParams{AeadParams: &typespb.AeadEncryptParams{}}}, &re)
	gd, err := s.cry.Decrypt(ctx, decryptReq("rest-"+aead, &re))
	require.NoError(t, err)
	require.Equal(t, msg, gd.GetPlaintext())

	ge, err := s.cry.Encrypt(ctx, &messagespb.EncryptRequest{KeyName: "grpc-" + aead, Plaintext: msg,
		ScopeParams: &messagespb.EncryptRequest_AeadParams{AeadParams: &typespb.AeadEncryptParams{}}})
	require.NoError(t, err)
	var rd messagespb.DecryptResponse
	dreq := decryptReq("", ge)
	s.post(t, "/v1/decrypt/grpc-"+aead, dreq, &rd)
	require.Equal(t, msg, rd.GetPlaintext())
	require.Equal(t, base64.StdEncoding.EncodeToString(msg), base64.StdEncoding.EncodeToString(rd.GetPlaintext()))
}

// comparable clears what differs between two keys created the same way.
func comparable(r *messagespb.CreateKeyResponse) *messagespb.CreateKeyResponse {
	c := proto.Clone(r).(*messagespb.CreateKeyResponse)
	md := c.GetKeyMetadata()
	if md == nil {
		return c
	}
	md.Name = ""
	clearVaryingFields(md.ProtoReflect())
	return c
}

func decryptReq(keyName string, enc *messagespb.EncryptResponse) *messagespb.DecryptRequest {
	return &messagespb.DecryptRequest{
		KeyName:     keyName,
		Ciphertext:  enc.GetCiphertext(),
		Metadata:    enc.GetMetadata(),
		ScopeParams: &messagespb.DecryptRequest_AeadParams{AeadParams: &typespb.AeadEncryptParams{}},
	}
}

// clearVaryingFields clears the identity, times, key bytes and anything the
// provider names per key (metadata map), which differ between two keys
// created from the same request.
func clearVaryingFields(m protoreflect.Message) {
	for _, name := range []protoreflect.Name{"key_id", "created_time", "updated_time", "public_key_bytes", "provider_metadata"} {
		if f := m.Descriptor().Fields().ByName(name); f != nil {
			m.Clear(f)
		}
	}
}
