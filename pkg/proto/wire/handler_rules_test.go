package wire_test

import (
	"context"
	"net/http"
	"testing"

	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

var jsonHeader = map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1"}

func TestAPathThatNamesNoProcedureIsRefused(t *testing.T) {
	h, err := wire.Handler(newServer(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		path   string
		status int
		code   string
	}{
		{"a method that the service does not have", "/tilism.access.hostsync.v1.HostSyncService/NoSuchMethod", 501, "unimplemented"},
		{"a path that is no procedure path", "/nope", 404, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := post(t, h, "POST", row.path, jsonHeader, []byte("{}")); got.status != row.status || got.code != row.code {
				t.Errorf("got status %d code %q, want status %d code %q", got.status, got.code, row.status, row.code)
			}
		})
	}
}

func TestHandlerDoesNotCompressAResponse(t *testing.T) {
	h, err := wire.Handler(newServer(t))
	if err != nil {
		t.Fatal(err)
	}
	header := map[string]string{"Content-Type": "application/json", "Connect-Protocol-Version": "1", "Accept-Encoding": "gzip"}
	got := post(t, h, "POST", hostsyncv1connect.HostSyncServiceFetchProcedure, header, []byte(okFetch))
	if got.status != http.StatusOK || got.encoding != "" {
		t.Errorf("got status %d with Content-Encoding %q, want status 200 and none", got.status, got.encoding)
	}
}

type bigPolicy struct{ stub }

func (bigPolicy) GetPolicy(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
	return &hostsyncv1.HostSyncServiceGetPolicyResponse{Policy: worstEntry(4_400_000), Head: 1}, nil
}

func TestHandlerDoesNotSendAResponsePastItsCap(t *testing.T) {
	server := wire.NewServer()
	hostsyncv1connect.RegisterHostSyncServiceHandler(server.Connect(), bigPolicy{})
	h, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	got := post(t, h, "POST", hostsyncv1connect.HostSyncServiceGetPolicyProcedure, jsonHeader, []byte(`{"version":"1"}`))
	if got.status != http.StatusTooManyRequests || got.code != "resource_exhausted" {
		t.Errorf("got status %d code %q, want status 429 and resource_exhausted", got.status, got.code)
	}
}
