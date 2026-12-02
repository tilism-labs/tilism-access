//go:build unix

package syncd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const pendingKind = "pending"

// pending lists the requests that the host's delegation sees and stages the new ones in b, outside the grants files'
// caps. Sync reads nothing of a request, since apply judges each one, and a failing coordinator backs this step off and
// never fails the round.
func (s *syncd) pending(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, b *batch, h spool.PolicyHeld) {
	if h.Gone {
		return
	}
	s.retry(ctx, pendingKind, func() error { return s.listPending(ctx, api, b) })
}

// listPending makes 1 ListPending call for the most that a page holds and stages its new requests newest first, up to
// the round's wire.RequestFiles. A page of 32 would not do, because 32 requests that apply keeps refusing would then
// hold every older one off the host until they expire.
func (s *syncd) listPending(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, b *batch) error {
	cctx, cancel := context.WithTimeout(ctx, s.t.call)
	defer cancel()
	resp, err := api.ListPending(cctx, &hostsyncv1.HostSyncServiceListPendingRequest{Limit: ownerv1.MaxPage})
	if err != nil {
		return err
	}
	listed, staged := resp.GetRequests(), 0
	ids := make([]string, len(listed))
	for i, r := range listed {
		sum := sha256.Sum256(r.GetRequest().GetPayload())
		ids[i] = "request:" + hex.EncodeToString(sum[:])
	}
	s.rotate(ids)
	for i, r := range listed {
		if !s.fresh(b, ids[i]) || s.rotated[ids[i]] {
			continue
		}
		ok, err := b.addOutside(wire.Envelope{Build: s.Build, Kind: wire.KindRequest, Object: r.GetRequest().GetPayload(), Sigs: [][]byte{r.GetRequest().GetSig()}}, ids[i])
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		s.rotated[ids[i]] = true
		staged++
	}
	level := slog.LevelInfo
	if staged == 0 {
		level = slog.LevelDebug
	}
	s.Log.Log(ctx, level, "pending requests", "listed", len(listed), "staged", staged)
	return nil
}

// rotate keeps in s.rotated the IDs that the listing ids still holds, so that the set cannot outgrow the listing, and
// empties it once the listing holds no request that it lacks. fresh still holds a request back until the applied report
// changes or resendAfter passes, so a rotation never stages a request more often than that.
func (s *syncd) rotate(ids []string) {
	kept, done := map[string]bool{}, true
	for _, id := range ids {
		if s.rotated[id] {
			kept[id] = true
		} else {
			done = false
		}
	}
	if done {
		clear(kept)
	}
	s.rotated = kept
}
