//go:build unix

package syncd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
)

// heldPolicy is the record in outbox/policy.json, and false when there is none, so that a host with no delegation makes
// no call about one. A record that does not read is logged, and asks for nothing either.
func (s *syncd) heldPolicy() (spool.PolicyHeld, bool) {
	h, err := s.side.PolicyHeld()
	if errors.Is(err, os.ErrNotExist) {
		return spool.PolicyHeld{}, false
	}
	if err != nil {
		s.Log.Warn("outbox/policy.json does not read, so sync asks for no policy and lists no pending requests", "err", logText(err))
		return spool.PolicyHeld{}, false
	}
	return h, true
}

// policy asks the coordinator for what apply's follower needs next and stages the answer in b, outside the grants
// files' caps. Nothing here is verified, since apply's follower checks every document, and a failing coordinator backs
// this step off and never fails the round.
func (s *syncd) policy(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, b *batch, h spool.PolicyHeld) {
	s.retry(ctx, "policy", func() error { return s.askPolicy(ctx, api, b, h) })
}

// askPolicy makes at most 2 GetPolicy calls and holds 1 answer at a time, so that sync's peak stays that of 1 Fetch
// answer. The first asks for the version h that apply holds, with its hash as if_not, and an answer with a document to it
// is a fork, which ends the step. Otherwise, when the head is ahead, the second asks for the next version.
func (s *syncd) askPolicy(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, b *batch, h spool.PolicyHeld) error {
	req := &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: h.Version}
	if h.Hash != "" && !h.Forked {
		req.IfNot = &h.Hash
	}
	var marker wire.Envelope
	fork := false
	for range 2 {
		resp, err := s.getPolicy(ctx, api, req)
		if coordinatorSaid(err, connect.CodeNotFound) {
			marker = wire.Envelope{Gone: true}
			break
		}
		if err != nil {
			return err
		}
		doc := resp.GetPolicy()
		if doc == nil && req.IfNot == nil {
			s.Log.Warn("the coordinator answered GetPolicy with no document to a request with no if_not, so sync stages nothing", "version", req.GetVersion())
			return nil
		}
		marker = wire.Envelope{Head: resp.GetHead()}
		if doc != nil {
			fork = req.IfNot != nil
			e := s.envelope(wire.KindPolicy, doc)
			e.Version = req.GetVersion()
			fresh, err := s.addPolicyFile(b, e, h.Forked)
			if err != nil {
				return err
			}
			if !fresh {
				break
			}
		}
		if fork || resp.GetHead() <= req.GetVersion() {
			break
		}
		req = &hostsyncv1.HostSyncServiceGetPolicyRequest{Version: req.GetVersion() + 1}
	}
	return s.addMarker(b, h, marker)
}

func (s *syncd) getPolicy(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, req *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
	cctx, cancel := context.WithTimeout(ctx, s.t.call)
	defer cancel()
	return api.GetPolicy(cctx, req)
}

// addPolicyFile stages the policy file e, and reports false with nothing staged for a document that sync delivered since
// the applied report last changed or resendAfter ago. The ID holds forked, so that the bytes that apply read as a fork's
// evidence are sent again once it asks for them as the held version's file.
func (s *syncd) addPolicyFile(b *batch, e wire.Envelope, forked bool) (bool, error) {
	sum := sha256.Sum256(e.Object)
	id := fmt.Sprintf("policy:%s:%t", hex.EncodeToString(sum[:]), forked)
	if !s.fresh(b, id) {
		return false, nil
	}
	return s.stagePolicy(b, e, id)
}

// addMarker stages m, the marker that the answers gave, only when it differs from the marker that policy.json echoes,
// which keeps a held Fetch's 25 s cycle from starting apply each time. That holds only while PolicyMarker.Allows reads
// no time: a marker that expired would have to be sent again whatever it said.
func (s *syncd) addMarker(b *batch, h spool.PolicyHeld, m wire.Envelope) error {
	if m.Gone == h.Gone && m.Head == h.Head {
		return nil
	}
	id := fmt.Sprintf("marker:%d:%t:%+v", m.Head, m.Gone, h)
	if !s.fresh(b, id) {
		return nil
	}
	m.Build, m.Kind, m.Version, m.Hash = s.Build, wire.KindMarker, h.Version, h.Hash
	_, err := s.stagePolicy(b, m, id)
	return err
}

// stagePolicy stages e through addOutside, and says why not when the batch has no room.
func (s *syncd) stagePolicy(b *batch, e wire.Envelope, id string) (bool, error) {
	ok, err := b.addOutside(e, id)
	if err == nil && !ok {
		err = fmt.Errorf("syncd: the round already holds the most %s files that apply's second pass reads", e.Kind)
	}
	return ok, err
}
