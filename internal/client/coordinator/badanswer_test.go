package coordinator

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type overCapInvite struct {
	agentv1connect.UnimplementedAgentServiceHandler
}

func (overCapInvite) GetInvite(context.Context, *agentv1.GetInviteRequest) (*agentv1.GetInviteResponse, error) {
	return &agentv1.GetInviteResponse{
		State: ownerv1.InviteState_INVITE_STATE_JOINED, Invite: &commonv1.Signed{Payload: bytes.Repeat([]byte{'x'}, agentdoc.MaxInvite+1)},
	}, nil
}

func startProxy400(t *testing.T) *svc.Service {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("<html><body>400 Bad Request</body></html>"))
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBadAnswerIsOnlyTheClientsRefusalOfAnAnswerOverTheCaps(t *testing.T) {
	const tenant = "11111111-2222-4333-8444-555555555555"
	sign := func(_, _ string, _ []byte) (string, error) { return "a read token", nil }
	for _, tc := range []struct {
		name    string
		service func(t *testing.T) *svc.Service
		bad     bool
	}{
		{"an answer over the schema's caps", func(t *testing.T) *svc.Service {
			return startReadFake(t, func(s *wire.Server) { agentv1connect.RegisterAgentServiceHandler(s.Connect(), overCapInvite{}) }, func(string) {}, nil)
		}, true},
		{"a proxy's 400 whose body is no Connect error", startProxy400, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := GetInvite(t.Context(), tc.service(t), tenant, sign)
			if err == nil || BadAnswer(err) != tc.bad {
				t.Errorf("GetInvite = %v, which BadAnswer reports as %t, want an error that it reports as %t", err, BadAnswer(err), tc.bad)
			}
		})
	}
}
