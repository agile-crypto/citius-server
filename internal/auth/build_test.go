package auth_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	zauth "github.com/agile-crypto/zitadel-grpc-auth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/agile-crypto/citius-server/internal/auth"
)

// countingIntrospector is a stub that records how often it is called and
// returns active claims with no permissions.
type countingIntrospector struct{ calls atomic.Int32 }

func (c *countingIntrospector) Introspect(_ context.Context, _ string) (*zauth.Claims, time.Time, error) {
	c.calls.Add(1)
	return zauth.NewClaims(map[string]any{"active": true}), time.Time{}, nil
}

// TestBuild_UsesConfiguredIntrospector shows that Config.Introspector is the
// introspector the real interceptor chain calls (citius-server#32, T-2).
func TestBuild_UsesConfiguredIntrospector(t *testing.T) {
	prev := auth.SetEnabledForTest(false)
	t.Cleanup(func() { auth.SetEnabledForTest(prev) })

	stub := &countingIntrospector{}
	opts, closer, err := auth.Build(auth.Config{Enabled: true, Introspector: stub})
	require.NoError(t, err)
	t.Cleanup(func() { _ = closer.Close() })

	client := healthClientThrough(t, opts)

	// No token: refused before the introspector is asked.
	_, err = client.Check(context.Background(), &healthpb.HealthCheckRequest{})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Equal(t, int32(0), stub.calls.Load())

	// A token: the stub is asked; health has no policy entry, so default-deny.
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer t")
	_, err = client.Check(ctx, &healthpb.HealthCheckRequest{})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Equal(t, int32(1), stub.calls.Load())
}

func healthClientThrough(t *testing.T, opts []grpc.ServerOption) healthpb.HealthClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(opts...)
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return healthpb.NewHealthClient(conn)
}
