package rest_test

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	messagespb "github.com/agile-crypto/citius-api-go/gen/go/messages"
	servicespb "github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	"github.com/agile-crypto/citius-server/internal/cmd/server"
	"github.com/agile-crypto/citius-server/internal/rest"
)

// fakeKeys is a KeyManagement server whose behaviour each test sets.
type fakeKeys struct {
	servicespb.UnimplementedKeyManagementServiceServer
	listKeys func(context.Context, *messagespb.ListKeysRequest) (*messagespb.ListKeysResponse, error)
	md       chan metadata.MD
}

func (f *fakeKeys) ListKeys(ctx context.Context, req *messagespb.ListKeysRequest) (*messagespb.ListKeysResponse, error) {
	if f.md != nil {
		md, _ := metadata.FromIncomingContext(ctx)
		f.md <- md
	}
	if f.listKeys != nil {
		return f.listKeys(ctx, req)
	}
	return &messagespb.ListKeysResponse{}, nil
}

// newFakeEnv serves fake over bufconn; dial lets a test choose the client
// connection (the TC-23 control uses one without the raised receive limit).
func newFakeEnv(t *testing.T, fake *fakeKeys, dial func(*bufconn.Listener) (*grpc.ClientConn, error)) *env {
	t.Helper()
	gs := grpc.NewServer()
	servicespb.RegisterKeyManagementServiceServer(gs, fake)
	lis := bufconn.Listen(1 << 20)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	if dial == nil {
		dial = rest.DialInProcess
	}
	conn, err := dial(lis)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	h, err := rest.New(conn, server.Services{KeyManagement: true}, rest.Options{})
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{srv: srv, grpc: gs, conn: conn, client: srv.Client()}
}

// TC-11, the non-domain half: a plain Go error from a server is 500
// {13, "internal error"}, with no text of the error.
func TestErrorBody_NonDomain(t *testing.T) {
	e := newFakeEnv(t, &fakeKeys{listKeys: func(context.Context, *messagespb.ListKeysRequest) (*messagespb.ListKeysResponse, error) {
		return nil, errors.New("secret detail from deep inside")
	}}, nil)
	r := e.do(t, "GET", "/v1/keys", "")
	requireRefusal(t, r, 500, 13, "internal error")
	require.NotContains(t, r.body, "secret")
}

// TC-23: a ListKeys response over 4 MiB reaches the REST client complete;
// the control conn without MaxCallRecvMsgSize fails.
func TestLargeResponse(t *testing.T) {
	big := func(context.Context, *messagespb.ListKeysRequest) (*messagespb.ListKeysResponse, error) {
		keys := make([]*messagespb.KeyMetadata, 0, 6000)
		for i := 0; i < 6000; i++ {
			keys = append(keys, &messagespb.KeyMetadata{Name: strings.Repeat("k", 1000)})
		}
		return &messagespb.ListKeysResponse{Keys: keys}, nil
	}

	e := newFakeEnv(t, &fakeKeys{listKeys: big}, nil)
	r := e.do(t, "GET", "/v1/keys", "")
	require.Equal(t, 200, r.status)
	require.Greater(t, len(r.body), 4<<20)
	keys, ok := r.json["keys"].([]any)
	require.True(t, ok)
	require.Len(t, keys, 6000)

	control := newFakeEnv(t, &fakeKeys{listKeys: big}, func(lis *bufconn.Listener) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///c",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
	})
	r = control.do(t, "GET", "/v1/keys", "")
	require.Equal(t, 429, r.status, "the default 4 MiB receive limit refuses it (ResourceExhausted)")
}

// TC-5: only Authorization becomes gRPC metadata; custom headers and
// Grpc-Metadata-* do not.
func TestHeaders_OnlyAuthorization(t *testing.T) {
	fake := &fakeKeys{md: make(chan metadata.MD, 1)}
	e := newFakeEnv(t, fake, nil)
	r := e.do(t, "GET", "/v1/keys", "",
		"Authorization", "Bearer abc",
		"X-Custom", "1",
		"Grpc-Metadata-Injected", "2",
		"Grpc-Timeout", "")
	require.Equal(t, 200, r.status, r.body)
	md := <-fake.md
	require.Equal(t, []string{"Bearer abc"}, md.Get("authorization"))
	for k := range md {
		require.False(t, strings.Contains(k, "custom") || strings.Contains(k, "injected"), k)
		require.False(t, strings.HasPrefix(k, "grpcgateway-"), k)
	}
}
