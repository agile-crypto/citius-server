package rest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Fixed refusal texts for the guards (Done when 6).
const (
	msgContentType  = "content type must be application/json"
	msgTooLarge     = "request body too large"
	msgNameMismatch = "name in path and body differ"
	msgHost         = "host not allowed"
)

// guards are the request checks that run after routing and before the
// gateway decodes the request (citius-server#32, Done when 5). grpc-gateway
// allows unknown query parameters and lets a path value silently override
// the body, so these are not left to its defaults (risk R-1).
type guards struct {
	routes  routeTable
	maxBody int64
}

func (g *guards) middleware(next runtime.HandlerFunc) runtime.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, pathParams map[string]string) {
		rt, ok := g.lookup(r)
		if !ok {
			// Every registered handler has a route entry; fail closed.
			writeError(w, http.StatusInternalServerError, codes.Internal, msgInternal)
			return
		}
		if !hasJSONContentType(r) {
			writeError(w, http.StatusUnsupportedMediaType, codes.InvalidArgument, msgContentType)
			return
		}
		body, res := g.readBody(w, r)
		switch res {
		case bodyTooLarge:
			writeError(w, http.StatusRequestEntityTooLarge, codes.ResourceExhausted, msgTooLarge)
			return
		case bodyUnreadable:
			writeError(w, http.StatusBadRequest, codes.InvalidArgument, msgInvalidBody)
			return
		case bodyOK:
		}
		if !queryAllowed(rt, r, pathParams) {
			writeError(w, http.StatusBadRequest, codes.InvalidArgument, msgInvalidQuery)
			return
		}
		if namesDiffer(rt.request, body, pathParams) {
			writeError(w, http.StatusBadRequest, codes.InvalidArgument, msgNameMismatch)
			return
		}
		next(w, r, pathParams)
	}
}

func (g *guards) lookup(r *http.Request) (route, bool) {
	pat, ok := runtime.HTTPPattern(r.Context())
	if !ok {
		return route{}, false
	}
	rt, ok := g.routes[routeKey(r.Method, pat.String())]
	return rt, ok
}

// hasBody reports whether the request carries a body: a positive or an
// unknown Content-Length.
func hasBody(r *http.Request) bool {
	return r.ContentLength != 0
}

// hasJSONContentType accepts application/json with any parameters. A request
// without a body needs no content type and is read as {}.
func hasJSONContentType(r *http.Request) bool {
	if !hasBody(r) {
		return true
	}
	ct := r.Header.Values("Content-Type")
	if len(ct) != 1 {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct[0])
	return err == nil && mt == "application/json"
}

type bodyResult int

const (
	bodyOK bodyResult = iota
	bodyTooLarge
	bodyUnreadable
)

// readBody reads the whole body under the limit and hands it on re-buffered.
// Over the limit, announced by Content-Length or found while reading, is
// bodyTooLarge.
func (g *guards) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bodyResult) {
	if r.ContentLength > g.maxBody {
		return nil, bodyTooLarge
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, bodyOK
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.maxBody))
	_ = r.Body.Close()
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, bodyTooLarge
		}
		return nil, bodyUnreadable
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	return b, bodyOK
}

// queryAllowed applies the query allow-list: none on body:"*" routes; on the
// others, only the request message's fields not bound to the path.
func queryAllowed(rt route, r *http.Request, pathParams map[string]string) bool {
	q := r.URL.Query()
	if len(q) == 0 {
		return r.URL.RawQuery == "" || strings.Trim(r.URL.RawQuery, "&") == ""
	}
	if rt.bodyAll {
		return false
	}
	for key := range q {
		if !allowedQueryParam(rt.request, key, pathParams) {
			return false
		}
	}
	return true
}

// namesDiffer reports whether the body sets a path variable (in either JSON
// spelling, nested as in instance.instance_id) to another value than the
// path. An absent value passes. A body that is not a JSON object is left to
// the decoder, which refuses it as an invalid body (risk R-9).
func namesDiffer(md protoreflect.MessageDescriptor, body []byte, pathParams map[string]string) bool {
	if len(pathParams) == 0 || len(bytes.TrimSpace(body)) == 0 {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return false
	}
	for name, want := range pathParams {
		for _, v := range valuesAt(md, obj, strings.Split(name, ".")) {
			if v == nil {
				continue // JSON null is "not set"
			}
			if s, ok := v.(string); !ok || s != want {
				return true
			}
		}
	}
	return false
}

// valuesAt returns every value the body holds at the dotted field path,
// under the proto name or the JSON name of each segment.
func valuesAt(md protoreflect.MessageDescriptor, obj map[string]any, segs []string) []any {
	if md == nil {
		return nil
	}
	f := md.Fields().ByTextName(segs[0])
	if f == nil {
		return nil
	}
	keys := []string{f.TextName()}
	if j := f.JSONName(); j != f.TextName() {
		keys = append(keys, j)
	}
	var out []any
	for _, key := range keys {
		v, ok := obj[key]
		if !ok {
			continue
		}
		if len(segs) == 1 {
			out = append(out, v)
			continue
		}
		if child, ok := v.(map[string]any); ok {
			out = append(out, valuesAt(f.Message(), child, segs[1:])...)
		}
	}
	return out
}

// hostCheck refuses, with 403, a Host other than localhost, 127.0.0.1 or
// [::1] with the listener's port (DNS-rebinding defence when auth is off,
// ADR 0002).
func hostCheck(port string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host, port) {
			writeError(w, http.StatusForbidden, codes.PermissionDenied, msgHost)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport, port string) bool {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil || p != port {
		return false
	}
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}
