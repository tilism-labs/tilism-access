package wire_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

const okFetch = `{"previous":"sha256:` + hash64 + `","nonce":"` + hash64 + `","audience":"an audience"}`

const hash64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type stub struct {
	hostsyncv1connect.UnimplementedHostSyncServiceHandler
}

func (stub) Fetch(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
	return &hostsyncv1.FetchResponse{}, nil
}

const probe = "/test.v1.Probe/Read"

func newServer(t *testing.T) *wire.Server {
	t.Helper()
	server := wire.NewServer()
	hostsyncv1connect.RegisterHostSyncServiceHandler(server.Connect(), stub{})
	server.Connect().Register(connect.Method{
		Spec: connect.Spec{StreamType: connect.StreamTypeUnary, IdempotencyLevel: connect.IdempotencyNoSideEffects, Procedure: probe, Schema: method(t, nil, nil)},
		Handler: func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
			var req commonv1.Entry
			if err := stream.Receive(&req); err != nil {
				return err
			}
			return stream.Send(&commonv1.Entry{})
		},
	})
	return server
}

type reply struct {
	status   int
	code     string
	msg      string
	encoding string
	allow    string
}

func post(t *testing.T, h http.Handler, method, path string, header map[string]string, body []byte) reply {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	r := reply{status: resp.StatusCode, encoding: resp.Header.Get("Content-Encoding"), allow: resp.Header.Get("Allow")}
	var e struct{ Code, Message string }
	if json.Unmarshal(raw, &e) == nil {
		r.code, r.msg = e.Code, e.Message
	} else {
		r.msg = string(raw)
	}
	return r
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestEveryProcedureRefusesWhatTheOptionsRefuse(t *testing.T) {
	base := map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
	with := func(k, v string) map[string]string {
		h := map[string]string{}
		for hk, hv := range base {
			h[hk] = hv
		}
		h[k] = v
		return h
	}
	server := newServer(t)
	full, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	// The binary row runs without the middleware so that it proves the codec option alone.
	optionsOnly := http.NewServeMux()
	connecthttp.Mount(optionsOnly, server.Connect(), wire.HandlerOptions()...)

	for spec := range server.Connect().Specs() {
		reqCap, _, err := wire.Caps(spec)
		if err != nil {
			t.Fatal(err)
		}
		rows := []struct {
			name   string
			h      http.Handler
			method string
			header map[string]string
			body   []byte
			status int
			code   string
			msg    string
			allow  string
		}{
			{"unknown field", full, "POST", base, []byte(`{"nope":1}`), 400, "invalid_argument", "unknown field", ""},
			{"binary protobuf", optionsOnly, "POST", with("Content-Type", "application/proto"), []byte("{}"), 415, "", "", ""},
			{"JSON with a parameter", full, "POST", with("Content-Type", "application/json; charset=utf-8"), []byte("{}"), 415, "", "application/json", ""},
			{"gRPC", full, "POST", with("Content-Type", "application/grpc"), []byte("{}"), 415, "", "application/json", ""},
			{"gzip body", full, "POST", with("Content-Encoding", "gzip"), gz(t, "{}"), 501, "unimplemented", "gzip", ""},
			{"oversize body", full, "POST", base, []byte("{}" + strings.Repeat(" ", reqCap)), 429, "resource_exhausted", "larger than", ""},
			{"GET", full, "GET", base, nil, 405, "", "POST", "POST"},
			{"HEAD", full, "HEAD", base, nil, 405, "", "", "POST"},
			{"no protocol header", full, "POST", map[string]string{"Content-Type": "application/json"}, []byte("{}"), 400, "invalid_argument", "Connect-Protocol-Version", ""},
			{"protocol version 2", full, "POST", with("Connect-Protocol-Version", "2"), []byte("{}"), 400, "invalid_argument", "Connect-Protocol-Version", ""},
		}
		for _, r := range rows {
			t.Run(spec.Procedure+"/"+r.name, func(t *testing.T) {
				got := post(t, r.h, r.method, spec.Procedure, r.header, r.body)
				if got.status != r.status || got.code != r.code || !strings.Contains(got.msg, r.msg) || got.allow != r.allow {
					t.Errorf("got status %d code %q msg %q Allow %q, want status %d code %q msg containing %q Allow %q",
						got.status, got.code, got.msg, got.allow, r.status, r.code, r.msg, r.allow)
				}
			})
		}
	}
}

func TestAMessageAtItsRequestCapPassesAndOneByteMoreIsRefused(t *testing.T) {
	server := newServer(t)
	h, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	var reqCap int
	for spec := range server.Connect().Specs() {
		if spec.Procedure == hostsyncv1connect.HostSyncServiceFetchProcedure {
			if reqCap, _, err = wire.Caps(spec); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		size   int
		status int
		code   string
	}{{"at the cap", reqCap, 200, ""}, {"1 byte over the cap", reqCap + 1, 429, "resource_exhausted"}} {
		t.Run(tc.name, func(t *testing.T) {
			got := post(t, h, "POST", hostsyncv1connect.HostSyncServiceFetchProcedure, jsonHeader, []byte(okFetch+strings.Repeat(" ", tc.size-len(okFetch))))
			if got.status != tc.status || got.code != tc.code {
				t.Errorf("a body of %d bytes: got status %d code %q, want status %d code %q", tc.size, got.status, got.code, tc.status, tc.code)
			}
		})
	}
}

func TestTheWireLayerDecidesNothingFromTheHeadersOfOtherLayers(t *testing.T) {
	h, err := wire.Handler(newServer(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][2]string{
		{"Tlmaccess-Read", "junk.junk"}, {"Tlmaccess-Call", "junk.junk"}, {"Tlmaccess-Tenant", "not-a-tenant"},
		{"Authorization", "Bearer x"}, {"X-Forwarded-For", "203.0.113.9"}, {"User-Agent", "not-a-client"}, {"Connect-Timeout-Ms", "5000"},
	} {
		t.Run(extra[0], func(t *testing.T) {
			header := map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1", extra[0]: extra[1]}
			if got := post(t, h, "POST", hostsyncv1connect.HostSyncServiceFetchProcedure, header, []byte(okFetch)); got.status != 200 {
				t.Errorf("got status %d code %q msg %q, want 200", got.status, got.code, got.msg)
			}
		})
	}
}

func TestInterceptorValidatesEveryRequest(t *testing.T) {
	header := map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
	tests := []struct {
		name      string
		procedure string
		body      string
		status    int
		code      string
		msg       string
	}{
		{"valid request", hostsyncv1connect.HostSyncServiceFetchProcedure, okFetch, 200, "", ""},
		{"request fails Validate", hostsyncv1connect.HostSyncServiceFetchProcedure, `{}`, 400, "invalid_argument", "nonce"},
		{"request type has no Validate", probe, `{"object":"AA=="}`, 500, "internal", "no Validate"},
	}
	h, err := wire.Handler(newServer(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := post(t, h, "POST", tc.procedure, header, []byte(tc.body))
			if got.status != tc.status || got.code != tc.code || !strings.Contains(got.msg, tc.msg) {
				t.Errorf("got status %d code %q msg %q, want status %d code %q msg containing %q",
					got.status, got.code, got.msg, tc.status, tc.code, tc.msg)
			}
		})
	}
}
