//go:build unix

package syncd

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (f *fixture) writeApprovals(n int) {
	f.t.Helper()
	var a spool.Approvals
	for i := range n {
		a.Entries = append(a.Entries, spool.Approval{ID: fmt.Sprintf("%032x", i), Cert: fmt.Appendf(nil, "certificate %d", i)})
	}
	if err := f.apply.WriteApprovals(a); err != nil {
		f.t.Fatal(err)
	}
}

func answered(v ownerv1.UploadVerdict, refusal *ownerv1.Refusal) func(context.Context, *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error) {
	return func(context.Context, *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error) {
		return &hostsyncv1.HostSyncServiceApproveResponse{Verdict: v, Refusal: refusal}, nil
	}
}

func failed(code connect.Code) func(context.Context, *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error) {
	return func(context.Context, *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error) {
		return nil, failWith(code)
	}
}

func TestSyncPostsEachApprovalUntilTheCoordinatorAnswers(t *testing.T) {
	refusal := func(r ownerv1.Refusal) *ownerv1.Refusal { return &r }
	for _, c := range []struct {
		name   string
		answer func(context.Context, *hostsyncv1.HostSyncServiceApproveRequest) (*hostsyncv1.HostSyncServiceApproveResponse, error)
		posts  int
	}{
		{"refused as stale", answered(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refusal(ownerv1.Refusal_REFUSAL_STALE)), 1},
		{"not found", failed(connect.CodeNotFound), 1},
		{"invalid argument", failed(connect.CodeInvalidArgument), 1},
		{"unauthenticated", failed(connect.CodeUnauthenticated), 2},
		{"unavailable", failed(connect.CodeUnavailable), 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.approve = c.answer
			f.point(k)
			f.report("")
			f.writeApprovals(1)
			s, w := f.start()
			s.t.backoff, s.t.maxBackoff = 0, 0
			for range 2 {
				if _, err := s.round(t.Context(), w); err != nil {
					t.Fatal(err)
				}
			}
			if n := k.approvals(); n != c.posts {
				t.Errorf("%s: posted %d times in 2 rounds; want %d", c.name, n, c.posts)
			}
		})
	}
}

func TestANewCoordinatorIsPostedEveryApprovalAgain(t *testing.T) {
	f := newFixture(t)
	first, second := newCoordinator(t), newCoordinator(t)
	f.point(first)
	f.report("")
	f.writeApprovals(1)
	s, w := f.start()
	round := func() {
		t.Helper()
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
	}
	round()
	f.point(second)
	round()
	if n := first.approvals(); n != 1 {
		t.Errorf("the first coordinator had %d Approve calls; want 1", n)
	}
	if n := second.approvals(); n != 1 {
		t.Errorf("the new coordinator had %d Approve calls; want 1", n)
	}
}
