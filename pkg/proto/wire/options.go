package wire

import (
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// HandlerOptions are the options every server mounts its procedures with; most callers use [Handler]. A caller that
// mounts with these options alone also serves GET for every procedure marked NO_SIDE_EFFECTS, and gRPC by content type,
// because only Handler's POST-only guard refuses those.
func HandlerOptions() []connecthttp.Option {
	return []connecthttp.Option{
		connecthttp.WithCodecs(Codec()),
		connecthttp.WithCompressors(),
		connecthttp.WithRequireConnectProtocolHeader(),
		connecthttp.WithConditionalOptions(func(spec connect.Spec) []connecthttp.Option {
			req, resp, err := Caps(spec)
			if err != nil {
				// A caller that mounts it by hand gets a cap that no message fits, never the 4 MiB default or no limit
				// at all.
				req, resp = 1, 1
			}
			return []connecthttp.Option{connecthttp.WithReadMaxBytes(req), connecthttp.WithSendMaxBytes(resp)}
		}),
	}
}

// ClientOptions are the options every client is built with. Most callers use [NewClient]; a response is read up to the
// procedure's max_response_bytes.
func ClientOptions() []connecthttp.Option {
	return []connecthttp.Option{
		connecthttp.WithCodecs(Codec()),
		connecthttp.WithCompressors(),
		connecthttp.WithConditionalOptions(func(spec connect.Spec) []connecthttp.Option {
			req, resp, err := Caps(spec)
			if err != nil {
				// A caller that builds the transport by hand gets a cap that no message fits.
				req, resp = 1, 1
			}
			return []connecthttp.Option{connecthttp.WithReadMaxBytes(resp), connecthttp.WithSendMaxBytes(req)}
		}),
	}
}

// Caps returns the request and response caps of a procedure, in bytes of its JSON encoding, with
// [commonv1.DefaultWireMax] for an unset cap. A procedure with no method descriptor, or a cap set to 0, is an error,
// because connect-go reads a cap of 0 as no limit.
func Caps(spec connect.Spec) (request, response int, err error) {
	md, ok := spec.Schema.(protoreflect.MethodDescriptor)
	if !ok {
		return 0, 0, fmt.Errorf("wire: %s has no method descriptor, so it has no caps", spec.Procedure)
	}
	opts, ok := md.Options().(*descriptorpb.MethodOptions)
	if !ok {
		return 0, 0, fmt.Errorf("wire: %s has no method options", spec.Procedure)
	}
	if request, err = capOf(opts, commonv1.E_MaxRequestBytes); err != nil {
		return 0, 0, fmt.Errorf("wire: %s max_request_bytes: %w", spec.Procedure, err)
	}
	if response, err = capOf(opts, commonv1.E_MaxResponseBytes); err != nil {
		return 0, 0, fmt.Errorf("wire: %s max_response_bytes: %w", spec.Procedure, err)
	}
	return request, response, nil
}

func capOf(opts *descriptorpb.MethodOptions, ext protoreflect.ExtensionType) (int, error) {
	if !proto.HasExtension(opts, ext) {
		return commonv1.DefaultWireMax, nil
	}
	n, ok := proto.GetExtension(opts, ext).(uint32)
	if !ok || n == 0 {
		return 0, errors.New("must be above 0")
	}
	return int(n), nil
}

// Handler serves every procedure registered on server with [HandlerOptions] and the HTTP rules of [requireJSONPost]. It
// takes only a [Server], so no procedure is served without the validating interceptor, and it refuses a server that has
// a procedure with no usable caps.
func Handler(server *Server) (http.Handler, error) {
	if server == nil || server.server == nil {
		return nil, errors.New("wire: no server")
	}
	for spec := range server.server.Specs() {
		if _, _, err := Caps(spec); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	connecthttp.Mount(mux, server.server, HandlerOptions()...)
	return requireJSONPost(mux), nil
}

// requireJSONPost refuses what the Connect options cannot. v2 handlers accept gRPC and gRPC-Web by content type
// whatever the options say, and answer GET for any procedure marked NO_SIDE_EFFECTS, with no switch to turn either off.
func requireJSONPost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "only POST is served", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "only the Connect protocol with application/json is served", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}
