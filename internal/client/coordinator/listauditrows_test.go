package coordinator

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/audit/audittest"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

type auditFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	answer func() (*ownerv1.ListAuditRowsResponse, error)
}

func (f auditFake) ListAuditRows(context.Context, *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
	return f.answer()
}

func TestListAuditRowsTellsATenantWithNoRowFromAFailure(t *testing.T) {
	const tenant = "11111111-2222-4333-8444-555555555555"
	head := audittest.NewKey(t, 1).Sign(t, auditlog.Head{Hash: strings.Repeat("ab", 32), Seq: 1, Tenant: audittest.Tenant, TS: 1})
	page := &ownerv1.ListAuditRowsResponse{Head: head, FirstSeq: 1}
	for _, tc := range []struct {
		name    string
		answer  func() (*ownerv1.ListAuditRowsResponse, error)
		wantOK  bool
		wantErr bool
	}{
		{"a page", func() (*ownerv1.ListAuditRowsResponse, error) { return page, nil }, true, false},
		{"a tenant with no row", func() (*ownerv1.ListAuditRowsResponse, error) {
			return nil, connect.NewError(connect.CodeNotFound, "no row")
		}, false, false},
		{"a service that can't sign the head", func() (*ownerv1.ListAuditRowsResponse, error) {
			return nil, connect.NewError(connect.CodeUnavailable, "no key")
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			register := func(s *wire.Server) {
				ownerv1connect.RegisterOwnerServiceHandler(s.Connect(), auditFake{answer: tc.answer})
			}
			s := startReadFake(t, register, func(string) {}, nil)
			sign := func(_, _ string, _ []byte) (string, error) { return "a read token", nil }
			got, ok, err := ListAuditRows(t.Context(), s, tenant, sign, &ownerv1.ListAuditRowsRequest{Limit: 1})
			if (err != nil) != tc.wantErr || ok != tc.wantOK || (ok && got.GetFirstSeq() != 1) {
				t.Errorf("ListAuditRows = %v, %v, %v; want ok %v and an error %v", got, ok, err, tc.wantOK, tc.wantErr)
			}
		})
	}
}
