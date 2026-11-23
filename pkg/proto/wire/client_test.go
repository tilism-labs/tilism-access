package wire_test

import (
	"bytes"
	"cmp"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect/v2"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

func TestClientRefusesWhatACoordinatorMustNotSend(t *testing.T) {
	entry := `{"object":"` + strings.Repeat("QUFB", 20480) + `"}`
	records := `{"records":{"entries":[` + strings.TrimSuffix(strings.Repeat(entry+",", 9), ",") + `]}}`
	report := func(c hostsyncv1connect.HostSyncServiceClient) error {
		_, err := c.Report(t.Context(), &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: []byte("p"), Sig: []byte("s")}})
		return err
	}
	fetch := func(c hostsyncv1connect.HostSyncServiceClient) error {
		prev := "sha256:" + hash64
		_, err := c.Fetch(t.Context(), &hostsyncv1.FetchRequest{Previous: &prev, Nonce: hash64})
		return err
	}
	tests := []struct {
		name        string
		call        func(hostsyncv1connect.HostSyncServiceClient) error
		body        string
		contentType string
		want        connect.Code
	}{
		{"unknown field", report, `{"nope":1}`, "", connect.CodeInvalidArgument},
		{"response of exactly its cap", report, `{}` + strings.Repeat(" ", commonv1.DefaultWireMax-2), "", 0},
		{"response 1 byte over its cap", report, `{}` + strings.Repeat(" ", commonv1.DefaultWireMax-1), "", connect.CodeResourceExhausted},
		{"oversize response", report, `{}` + strings.Repeat(" ", commonv1.DefaultWireMax), "", connect.CodeResourceExhausted},
		{"answer past its limits", fetch, records, "", connect.CodeInternal},
		{"a content type that is not application/json", report, `{}`, "text/plain", connect.CodeUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", cmp.Or(tc.contentType, "application/json"))
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			client := hostsyncv1connect.NewHostSyncServiceClient(wire.NewClient(srv.Client(), srv.URL))
			err := tc.call(client)
			if got := connect.CodeOf(err); (err == nil) != (tc.want == 0) || err != nil && got != tc.want {
				t.Errorf("got %v with the code %v, want the code %v (0 is none)", err, got, tc.want)
			}
		})
	}
}

func TestClientSendsOnlyPostJSONTheProtocolVersionAndNoCompression(t *testing.T) {
	type sent struct {
		method string
		header http.Header
		body   []byte
	}
	seen := make(chan sent, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- sent{r.Method, r.Header.Clone(), body}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	client := hostsyncv1connect.NewHostSyncServiceClient(wire.NewClient(&http.Client{Transport: &http.Transport{DisableCompression: true}}, srv.URL))
	_, _ = client.Report(t.Context(), &hostsyncv1.ReportRequest{Report: &commonv1.Signed{Payload: []byte("p"), Sig: []byte("s")}})
	_, _ = client.GetPolicy(t.Context(), &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: 1})
	if len(seen) != 2 {
		t.Fatalf("the server saw %d requests, want 2", len(seen))
	}
	for i := range 2 {
		r := <-seen
		want := map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1", "Content-Encoding": ""}
		for name, value := range want {
			if got := r.header.Get(name); got != value {
				t.Errorf("request %d: %s = %q, want %q", i, name, got, value)
			}
		}
		if got := r.header.Get("Accept-Encoding"); got != "" && got != "identity" {
			t.Errorf("request %d: Accept-Encoding = %q, want none or identity", i, got)
		}
		if r.method != http.MethodPost || !bytes.HasPrefix(r.body, []byte("{")) {
			t.Errorf("request %d: method %s with the body %q, want POST and a JSON object", i, r.method, r.body)
		}
	}
}

func TestClientRefusesToSendARequestPastItsCap(t *testing.T) {
	var received atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		received.Add(n)
	}))
	t.Cleanup(srv.Close)
	client := hostsyncv1connect.NewHostSyncServiceClient(wire.NewClient(srv.Client(), srv.URL))
	_, err := client.Approve(t.Context(), &hostsyncv1.HostSyncServiceApproveRequest{Id: hash64[:32], Cert: make([]byte, commonv1.DefaultWireMax)})
	if got := connect.CodeOf(err); got != connect.CodeResourceExhausted {
		t.Errorf("got %v with the code %v, want the code %v", err, got, connect.CodeResourceExhausted)
	}
	srv.Close() // waits for the handler, so that received is final
	if n := received.Load(); n != 0 {
		t.Errorf("the server received %d bytes of the request, want none", n)
	}
}
