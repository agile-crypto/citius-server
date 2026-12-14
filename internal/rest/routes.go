package rest

import (
	"net/http"
	"regexp"
	"strings"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// route is what the request guards need to know about one REST binding:
// whether the whole request comes from the body, and the request message.
type route struct {
	bodyAll bool
	request protoreflect.MessageDescriptor
}

// routeTable maps "METHOD pattern" (the pattern in runtime.Pattern.String()
// form, e.g. "/v1/sign/{key_name=*}") to its route.
type routeTable map[string]route

var pathVar = regexp.MustCompile(`\{([^}=]+)\}`)

// patternString turns a google.api.http path ("/v1/sign/{key_name}") into the
// form runtime.Pattern.String() prints ("/v1/sign/{key_name=*}").
func patternString(path string) string {
	return pathVar.ReplaceAllString(path, "{$1=*}")
}

func routeKey(method, pattern string) string { return method + " " + pattern }

// buildRoutes reads the google.api.http rules of the given services from the
// generated descriptors, so the guards follow the contract in api, not a
// hand-kept list.
func buildRoutes(descs []*grpc.ServiceDesc) (routeTable, error) {
	t := routeTable{}
	for _, sd := range descs {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(sd.ServiceName))
		if err != nil {
			return nil, err
		}
		methods := d.(protoreflect.ServiceDescriptor).Methods()
		for i := 0; i < methods.Len(); i++ {
			m := methods.Get(i)
			rule, ok := proto.GetExtension(m.Options(), annotations.E_Http).(*annotations.HttpRule)
			if !ok || rule == nil {
				continue
			}
			for _, r := range append([]*annotations.HttpRule{rule}, rule.GetAdditionalBindings()...) {
				method, path := httpMethodAndPath(r)
				if method == "" {
					continue
				}
				t[routeKey(method, patternString(path))] = route{bodyAll: r.GetBody() == "*", request: m.Input()}
			}
		}
	}
	return t, nil
}

func httpMethodAndPath(r *annotations.HttpRule) (string, string) {
	switch p := r.GetPattern().(type) {
	case *annotations.HttpRule_Get:
		return http.MethodGet, p.Get
	case *annotations.HttpRule_Post:
		return http.MethodPost, p.Post
	case *annotations.HttpRule_Put:
		return http.MethodPut, p.Put
	case *annotations.HttpRule_Delete:
		return http.MethodDelete, p.Delete
	case *annotations.HttpRule_Patch:
		return http.MethodPatch, p.Patch
	default:
		return "", ""
	}
}

// fieldByEitherName finds a field by its proto name or its JSON name.
func fieldByEitherName(md protoreflect.MessageDescriptor, name string) protoreflect.FieldDescriptor {
	fields := md.Fields()
	if f := fields.ByTextName(name); f != nil {
		return f
	}
	return fields.ByJSONName(name)
}

// allowedQueryParam reports whether key names a field of md, as a dotted path
// in either spelling, that is not bound to a path variable. Intermediate
// segments must be singular message fields.
func allowedQueryParam(md protoreflect.MessageDescriptor, key string, pathVars map[string]string) bool {
	segs := strings.Split(key, ".")
	proto := make([]string, 0, len(segs))
	cur := md
	for i, s := range segs {
		if cur == nil || s == "" {
			return false
		}
		f := fieldByEitherName(cur, s)
		if f == nil {
			return false
		}
		proto = append(proto, f.TextName())
		if i < len(segs)-1 {
			if f.Message() == nil || f.Cardinality() == protoreflect.Repeated || f.IsMap() {
				return false
			}
			cur = f.Message()
		}
	}
	full := strings.Join(proto, ".")
	for v := range pathVars {
		if full == v || strings.HasPrefix(full, v+".") || strings.HasPrefix(v, full+".") {
			return false
		}
	}
	return true
}
