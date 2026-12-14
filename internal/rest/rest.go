// Package rest serves the Citius API as REST/JSON through grpc-gateway
// (citius-server#32).
//
// The gateway never calls handlers directly. Every REST call goes over a
// client connection to an in-process grpc.Server that has the same auth
// interceptors and services as the external one (ADR 0001 in citius-plans),
// so authentication, authorization and the error contract are the gRPC ones.
// The REST gateway adds no authorization or domain rules of its own; it only
// refuses malformed HTTP before it becomes gRPC.
package rest

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"time"

	servicespb "github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/agile-crypto/citius-server/internal/cmd/server"
)

// DefaultMaxBodyBytes is the request body limit when Options.MaxBodyBytes is 0.
const DefaultMaxBodyBytes int64 = 4 << 20

// Options configures the REST handler.
type Options struct {
	// MaxBodyBytes caps the request body; 0 means DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// HostCheckPort, when non-empty, turns the DNS-rebinding check on: the
	// Host header must be localhost, 127.0.0.1 or [::1] with exactly this
	// port. main sets it only with auth off on a TCP listener without
	// -allow-unauthenticated-remote (ADR 0002).
	HostCheckPort string
}

// DialInProcess connects to the in-process gRPC server behind lis. The
// receive limit is lifted, so the server's own send limit is the only cap on
// a response that reaches a REST client.
func DialInProcess(lis *bufconn.Listener) (*grpc.ClientConn, error) {
	if lis == nil {
		return nil, errors.New("rest: nil bufconn listener")
	}
	return grpc.NewClient("passthrough:///citius-in-process",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(math.MaxInt32)),
	)
}

type registration struct {
	desc     *grpc.ServiceDesc
	register func(context.Context, *runtime.ServeMux, *grpc.ClientConn) error
}

func selected(s server.Services) []registration {
	var out []registration
	add := func(on bool, d *grpc.ServiceDesc, f func(context.Context, *runtime.ServeMux, *grpc.ClientConn) error) {
		if on {
			out = append(out, registration{d, f})
		}
	}
	add(s.KeyManagement, &servicespb.KeyManagementService_ServiceDesc, servicespb.RegisterKeyManagementServiceHandler)
	add(s.Crypto, &servicespb.CryptoService_ServiceDesc, servicespb.RegisterCryptoServiceHandler)
	add(s.CryptoPolicy, &servicespb.CryptoPolicyService_ServiceDesc, servicespb.RegisterCryptoPolicyServiceHandler)
	add(s.Discovery, &servicespb.AlgorithmDiscoveryService_ServiceDesc, servicespb.RegisterAlgorithmDiscoveryServiceHandler)
	add(s.Provider, &servicespb.ProviderService_ServiceDesc, servicespb.RegisterProviderServiceHandler)
	add(s.KeyEstablishment, &servicespb.KeyEstablishmentService_ServiceDesc, servicespb.RegisterKeyEstablishmentServiceHandler)
	add(s.Streaming, &servicespb.StreamingCryptoService_ServiceDesc, servicespb.RegisterStreamingCryptoServiceHandler)
	return out
}

// New returns the REST handler for exactly the services selected in s, each
// call forwarded over conn.
func New(conn *grpc.ClientConn, s server.Services, opts Options) (http.Handler, error) {
	if conn == nil {
		return nil, errors.New("rest: nil gRPC client connection")
	}
	if opts.MaxBodyBytes < 0 {
		return nil, errors.New("rest: negative MaxBodyBytes")
	}
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	regs := selected(s)
	if len(regs) == 0 {
		return nil, errors.New("rest: no service selected")
	}
	descs := make([]*grpc.ServiceDesc, 0, len(regs))
	for _, r := range regs {
		descs = append(descs, r.desc)
	}
	routes, err := buildRoutes(descs)
	if err != nil {
		return nil, err
	}
	g := &guards{routes: routes, maxBody: opts.MaxBodyBytes}

	m := newJSONMarshaler()
	mux := runtime.NewServeMux(
		runtime.WithMarshalerOption(runtime.MIMEWildcard, m),
		// The query parser option sets a package-level parser in the gateway
		// runtime; this is the only ServeMux in the process.
		runtime.SetQueryParameterParser(&queryParser{}),
		// Authorization is the only header that becomes gRPC metadata. The
		// gateway forwards it itself (and adds x-forwarded-*), so the matcher
		// forwards nothing else; matching it here would send it twice.
		runtime.WithIncomingHeaderMatcher(func(string) (string, bool) { return "", false }),
		runtime.WithOutgoingHeaderMatcher(func(string) (string, bool) { return "", false }),
		runtime.WithOutgoingTrailerMatcher(func(string) (string, bool) { return "", false }),
		runtime.WithErrorHandler(handleError),
		runtime.WithRoutingErrorHandler(handleRoutingError),
		runtime.WithDisablePathLengthFallback(),
		runtime.WithDisableHTTPMethodOverride(),
		runtime.WithMiddlewares(g.middleware),
	)
	ctx := context.Background()
	for _, r := range regs {
		if err := r.register(ctx, mux, conn); err != nil {
			return nil, err
		}
	}
	var h http.Handler = mux
	if opts.HostCheckPort != "" {
		h = hostCheck(opts.HostCheckPort, h)
	}
	return h, nil
}

// NewHTTPServer wraps h in an http.Server with every timeout set.
func NewHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// errorBody is the one REST error shape: the gRPC code and the outermost
// message, never details.
type errorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// writeError is the one writer of REST error bodies.
func writeError(w http.ResponseWriter, httpStatus int, code codes.Code, msg string) {
	h := w.Header()
	for k := range h {
		h.Del(k)
	}
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(errorBody{Code: int(code), Message: msg}) //nolint:gosec // code is a small gRPC code
}

const msgInternal = "internal error"

// handleError writes errors from the gateway and from the gRPC server.
func handleError(_ context.Context, _ *runtime.ServeMux, _ runtime.Marshaler, w http.ResponseWriter, _ *http.Request, err error) {
	var he *runtime.HTTPStatusError
	if errors.As(err, &he) {
		if st, ok := status.FromError(he.Err); ok {
			writeError(w, he.HTTPStatus, st.Code(), st.Message())
			return
		}
		writeError(w, he.HTTPStatus, codeForHTTP(he.HTTPStatus), fixedTextForHTTP(he.HTTPStatus))
		return
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() == codes.Unknown {
		writeError(w, http.StatusInternalServerError, codes.Internal, msgInternal)
		return
	}
	writeError(w, runtime.HTTPStatusFromCode(st.Code()), st.Code(), st.Message())
}

// handleRoutingError writes the fixed bodies for routing refusals.
func handleRoutingError(_ context.Context, _ *runtime.ServeMux, _ runtime.Marshaler, w http.ResponseWriter, _ *http.Request, httpStatus int) {
	writeError(w, httpStatus, codeForHTTP(httpStatus), fixedTextForHTTP(httpStatus))
}

func codeForHTTP(s int) codes.Code {
	switch s {
	case http.StatusNotFound:
		return codes.NotFound
	case http.StatusMethodNotAllowed:
		return codes.Unimplemented
	case http.StatusBadRequest:
		return codes.InvalidArgument
	default:
		return codes.Internal
	}
}

func fixedTextForHTTP(s int) string {
	switch s {
	case http.StatusNotFound:
		return "not found"
	case http.StatusMethodNotAllowed:
		return "method not allowed"
	case http.StatusBadRequest:
		return "invalid request path"
	default:
		return msgInternal
	}
}
