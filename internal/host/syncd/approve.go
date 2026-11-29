//go:build unix

package syncd

import (
	"context"
	"errors"
	"log/slog"
	"os"

	"connectrpc.com/connect/v2"

	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const approvalsKind = "approvals"

// approvalRefusals are the codes that settle an Approve for good: not_found and invalid_argument. unauthenticated is not
// among them, because a host whose key document does not count is accepted again once the owner enrols it.
var approvalRefusals = []connect.Code{connect.CodeNotFound, connect.CodeInvalidArgument}

// postApprovals posts each certificate of outbox/approvals.json that the coordinator has not answered yet, in the file's
// order, at most maxPostsPerRound a round, and stops at the first failure. An answer of any verdict settles the entry.
func (s *syncd) postApprovals(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient) error {
	a, err := s.side.Approvals()
	if errors.Is(err, os.ErrNotExist) {
		clear(s.approved)
		return nil
	}
	if err != nil {
		return err
	}
	inFile := make(map[string]bool, len(a.Entries))
	for _, e := range a.Entries {
		inFile[e.ID] = true
	}
	for id := range s.approved {
		if !inFile[id] {
			delete(s.approved, id)
		}
	}
	posted := 0
	for _, e := range a.Entries {
		if s.approved[e.ID] {
			continue
		}
		if posted == maxPostsPerRound {
			s.backlog = true
			return nil
		}
		posted++
		if _, err := s.send(ctx, "approval "+e.ID, approvalRefusals, func(ctx context.Context) error {
			resp, err := api.Approve(ctx, &hostsyncv1.HostSyncServiceApproveRequest{Id: e.ID, Cert: e.Cert})
			if err == nil {
				s.logApproval(ctx, e.ID, resp)
			}
			return err
		}); err != nil {
			return err
		}
		s.approved[e.ID] = true
	}
	return nil
}

func (s *syncd) logApproval(ctx context.Context, id string, resp *hostsyncv1.HostSyncServiceApproveResponse) {
	level, refusal := slog.LevelInfo, resp.GetRefusal()
	if resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED && refusal != ownerv1.Refusal_REFUSAL_STALE && refusal != ownerv1.Refusal_REFUSAL_WINDOW {
		level = slog.LevelWarn
	}
	s.Log.Log(ctx, level, "approval answered", "id", id, "verdict", resp.GetVerdict().String(), "refusal", refusal.String())
}
