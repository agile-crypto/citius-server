package rest

import (
	"bytes"
	"errors"
	"io"
	"net/url"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/grpc-ecosystem/grpc-gateway/v2/utilities"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Fixed refusal texts (citius-server#32, Done when 6). Parser and library
// text never reaches the caller: it can echo input.
const (
	msgInvalidBody  = "invalid request body"
	msgInvalidQuery = "invalid query parameter"
)

var (
	errInvalidBody  = errors.New(msgInvalidBody)
	errInvalidQuery = errors.New(msgInvalidQuery)
)

// jsonMarshaler is protojson with EmitUnpopulated (so a failed Verify shows
// "valid": false) and unknown fields rejected. Its decoder reads the whole
// body, returns io.EOF for an empty one (decoded as {}), and replaces every
// other error with the fixed "invalid request body".
type jsonMarshaler struct {
	runtime.JSONPb
}

func newJSONMarshaler() *jsonMarshaler {
	return &jsonMarshaler{runtime.JSONPb{
		MarshalOptions:   protojson.MarshalOptions{EmitUnpopulated: true},
		UnmarshalOptions: protojson.UnmarshalOptions{DiscardUnknown: false},
	}}
}

// NewDecoder implements runtime.Marshaler.
func (m *jsonMarshaler) NewDecoder(r io.Reader) runtime.Decoder {
	return runtime.DecoderFunc(func(v any) error {
		msg, ok := v.(proto.Message)
		if !ok {
			return errInvalidBody
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return errInvalidBody
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return io.EOF
		}
		if err := m.UnmarshalOptions.Unmarshal(b, msg); err != nil {
			return errInvalidBody
		}
		return nil
	})
}

// Unmarshal implements runtime.Marshaler with the same fixed error text.
func (m *jsonMarshaler) Unmarshal(data []byte, v any) error {
	msg, ok := v.(proto.Message)
	if !ok {
		return errInvalidBody
	}
	if err := m.UnmarshalOptions.Unmarshal(data, msg); err != nil {
		return errInvalidBody
	}
	return nil
}

// queryParser wraps the gateway's default parser and replaces any error
// with the fixed "invalid query parameter".
type queryParser struct {
	runtime.DefaultQueryParser
}

// Parse implements runtime.QueryParameterParser.
func (p *queryParser) Parse(msg proto.Message, values url.Values, filter *utilities.DoubleArray) error {
	if err := p.DefaultQueryParser.Parse(msg, values, filter); err != nil {
		return errInvalidQuery
	}
	return nil
}
