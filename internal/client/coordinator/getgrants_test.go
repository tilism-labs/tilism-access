package coordinator

import (
	"context"
	"testing"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

type grantsFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	answer *ownerv1.GetGrantsResponse
}

func (f grantsFake) GetGrants(context.Context, *ownerv1.GetGrantsRequest) (*ownerv1.GetGrantsResponse, error) {
	return f.answer, nil
}

func TestGetGrantsRefusesAnAnswerThatHoldsNoDocument(t *testing.T) {
	const tenant = "11111111-2222-4333-8444-555555555555"
	entry := &commonv1.Entry{Object: []byte("grants")}
	for _, tc := range []struct {
		name    string
		answer  *ownerv1.GetGrantsResponse
		wantOK  bool
		wantErr bool
	}{
		{"an answer that holds a document", &ownerv1.GetGrantsResponse{Grants: entry}, true, false},
		{"an answer that holds no document", &ownerv1.GetGrantsResponse{}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			register := func(s *wire.Server) {
				ownerv1connect.RegisterOwnerServiceHandler(s.Connect(), grantsFake{answer: tc.answer})
			}
			s := startReadFake(t, register, func(string) {}, nil)
			sign := func(_, _ string, _ []byte) (string, error) { return "a read token", nil }
			got, ok, err := GetGrants(t.Context(), s, tenant, sign, "web1")
			if (err != nil) != tc.wantErr || ok != tc.wantOK || (ok && got.GetObject() == nil) {
				t.Errorf("GetGrants = %v, %v, %v; want ok %v and an error %v", got, ok, err, tc.wantOK, tc.wantErr)
			}
		})
	}
}
