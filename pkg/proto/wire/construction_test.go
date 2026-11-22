package wire_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

func u32(n uint32) *uint32 { return &n }

func method(t *testing.T, request, response *uint32) protoreflect.MethodDescriptor {
	t.Helper()
	opts := &descriptorpb.MethodOptions{}
	if request != nil {
		proto.SetExtension(opts, commonv1.E_MaxRequestBytes, *request)
	}
	if response != nil {
		proto.SetExtension(opts, commonv1.E_MaxResponseBytes, *response)
	}
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:       proto.String("test/v1/probe.proto"),
		Package:    proto.String("test.v1"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"tilism/access/common/v1/common.proto"},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("Probe"),
			Method: []*descriptorpb.MethodDescriptorProto{{
				Name: proto.String("Read"), InputType: proto.String(".tilism.access.common.v1.Entry"),
				OutputType: proto.String(".tilism.access.common.v1.Entry"), Options: opts,
			}},
		}},
	}, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	return fd.Services().Get(0).Methods().Get(0)
}

func spec(md protoreflect.MethodDescriptor) connect.Spec {
	s := connect.Spec{StreamType: connect.StreamTypeUnary, Procedure: "/test.v1.Probe/Read"}
	if md != nil {
		s.Schema = md
	}
	return s
}

// A cap of 0 reads as unlimited in connect-go, the one case where it would serve with no limit.
func TestHandlerAndClientRefuseAProcedureWithoutUsableCaps(t *testing.T) {
	tests := []struct {
		name string
		spec connect.Spec
		want string
	}{
		{"request cap of 0", spec(method(t, u32(0), nil)), "max_request_bytes: must be above 0"},
		{"response cap of 0", spec(method(t, nil, u32(0))), "max_response_bytes: must be above 0"},
		{"no method descriptor", spec(nil), "no method descriptor"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := wire.NewServer()
			server.Connect().Register(connect.Method{Spec: tc.spec, Handler: func(context.Context, connect.Spec, connect.ServerStream) error { return nil }})
			if _, err := wire.Handler(server); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Handler returned %v, want an error containing %q", err, tc.want)
			}
			client := wire.NewClient(http.DefaultClient, "http://127.0.0.1:0")
			err := client.CallUnary(t.Context(), tc.spec, &commonv1.Entry{}, &commonv1.Entry{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("a client call returned %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestClientRefusesAResponseTypeWithNoValidate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	client := wire.NewClient(srv.Client(), srv.URL)
	err := client.CallUnary(t.Context(), spec(method(t, nil, nil)), &commonv1.Entry{}, &commonv1.Entry{})
	if err == nil || !strings.Contains(err.Error(), "has no Validate") {
		t.Errorf("got %v, want an error containing %q", err, "has no Validate")
	}
}
