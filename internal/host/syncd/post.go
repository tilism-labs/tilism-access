//go:build unix

package syncd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1/hostsyncv1connect"
)

type call func(context.Context, hostsyncv1connect.HostSyncServiceClient) error

type queue struct {
	dir    string
	cursor string
	load   func(s *syncd, seq uint64) (call, error)
	// forGood are the codes of the coordinator's own refusals that no retry changes, so the file is taken as settled.
	forGood []connect.Code
	// judged says that the coordinator judges what this queue posts under the applied document of the last report that it
	// accepted, so the queue waits until a report that names the host's own applied document is accepted.
	judged bool
}

// reportRefusals are the codes that a report is dropped for: invalid_argument for a report that fails its signature or its
// parse, and failed_precondition for one that names a document outside the coordinator's tree.
var reportRefusals = []connect.Code{connect.CodeInvalidArgument, connect.CodeFailedPrecondition}

// queues are the login and the claim reports, each on its own cursor so that no reader mistakes a claim for a login,
// and the record copies of a push. A record is never dropped for failed_precondition, which would leave the 2 digests
// of the host's records apart for good.
var queues = []queue{
	{dir: spool.LoginsDir, cursor: spool.PostedLoginsName, forGood: reportRefusals, load: sealedLoad(spool.LoginsDir,
		func(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, r *commonv1.Signed) error {
			_, err := api.PostLogins(ctx, &hostsyncv1.PostLoginsRequest{Report: r})
			return err
		})},
	{dir: spool.ClaimsDir, cursor: spool.PostedClaimsName, forGood: reportRefusals, load: sealedLoad(spool.ClaimsDir,
		func(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, r *commonv1.Signed) error {
			_, err := api.PostClaims(ctx, &hostsyncv1.PostClaimsRequest{Report: r})
			return err
		})},
	{dir: spool.RecordsDir, cursor: spool.PostedRecordsName, forGood: []connect.Code{connect.CodeInvalidArgument}, load: (*syncd).loadRecord, judged: true},
}

func sealedLoad(dir string, post func(context.Context, hostsyncv1connect.HostSyncServiceClient, *commonv1.Signed) error) func(*syncd, uint64) (call, error) {
	return func(s *syncd, seq uint64) (call, error) {
		r, err := s.side.Report(dir, seq)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient) error {
			return post(ctx, api, signed(r))
		}, nil
	}
}

// loadRecord is the load of the record copies. The coordinator must answer a call with 1 verdict, so any other count is a
// failure, tried again after the backoff, and the cursor stays.
func (s *syncd) loadRecord(seq uint64) (call, error) {
	e, err := s.side.Record(seq)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient) error {
		resp, err := api.PostRecords(ctx, &hostsyncv1.PostRecordsRequest{Entries: []*commonv1.Entry{{Object: e.Object, Sigs: e.Sigs}}})
		if err != nil {
			return err
		}
		verdicts := resp.GetVerdicts()
		if len(verdicts) != 1 {
			return fmt.Errorf("the coordinator gave %d verdicts for 1 record", len(verdicts))
		}
		if verdicts[0] == hostsyncv1.RecordVerdict_RECORD_VERDICT_REFUSED {
			s.skipped++
			s.Log.Warn("the coordinator refused a record that the host holds, so sync skips it and the 2 digests of the host's records stay apart", "seq", seq, "skipped", s.skipped)
		}
		return nil
	}, nil
}

const appliedKind = "applied"

const maxCursor = 20

// maxPostsPerRound is the most reports of 1 queue that a round posts before it fetches, so that a backlog or a slow
// coordinator cannot hold Fetch back. The rest is posted by the rounds that follow (syncd.backlog).
const maxPostsPerRound = 64

// post sends the applied report when it is not the one last posted, then the certificates of approvals.json that the
// coordinator has not answered (postApprovals), then the login and the claim reports and the record copies above their
// cursors, oldest first. A failure starts or doubles only its kind's backoff, so it never stops the round's Fetch. The
// record copies wait until the coordinator has accepted a report that names the document of applied (s.accepted).
func (s *syncd) post(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, applied wire.Sealed, sum [32]byte) {
	hash := appliedHash(applied)
	if sum != s.posted {
		s.retry(ctx, appliedKind, func() error {
			taken, err := s.send(ctx, "applied report", reportRefusals, func(ctx context.Context) error {
				_, err := api.Report(ctx, &hostsyncv1.ReportRequest{Report: signed(applied)})
				return err
			})
			if err == nil {
				s.posted = sum
				if taken {
					s.accepted = hash
				}
			}
			return err
		})
	}
	// The certificates go before the queues, because an agent waits on one and no reader waits on a queue's report.
	s.retry(ctx, approvalsKind, func() error { return s.postApprovals(ctx, api) })
	for _, q := range queues {
		if q.judged && (hash == "" || hash != s.accepted) {
			s.Log.Debug("sync holds back the posts of a queue until the coordinator has accepted a report that names the applied document", "dir", q.dir)
			continue
		}
		s.retry(ctx, q.dir, func() error { return s.postQueue(ctx, api, q) })
	}
}

// appliedHash is the grants hash that an applied report names, and "" for a host that has applied none or a report that
// does not decode, which has the records wait.
func appliedHash(r wire.Sealed) string {
	a, err := hostreport.DecodeApplied(r.Payload)
	if err != nil {
		return ""
	}
	return a.Hash
}

func (s *syncd) retry(ctx context.Context, kind string, try func() error) {
	b := s.waits[kind]
	if !b.ready(time.Now()) {
		return
	}
	if err := try(); err != nil {
		wait := b.failed(time.Now(), s.t)
		s.Log.Log(ctx, s.failureLevel(err), "posting failed, so sync tries this kind again after its backoff", "kind", kind, "err", logText(err), "retry_in", wait)
	} else {
		b.succeeded()
	}
	s.waits[kind] = b
}

// postQueue posts each file of q above its cursor, in order, and advances the cursor only after the coordinator has taken
// the file or refused it for good, so a crash posts it again and never skips it. A cursor above every file starts again
// from 0, because apply's numbers restarted. A file that sync cannot read or that is no sealed report or record envelope
// is skipped, so that 1 bad file never blocks the queue.
func (s *syncd) postQueue(ctx context.Context, api hostsyncv1connect.HostSyncServiceClient, q queue) error {
	seqs, err := s.side.Reports(q.dir)
	if err != nil {
		return err
	}
	posted, highest := s.readCursor(q.cursor), uint64(0)
	for _, seq := range seqs {
		highest = max(highest, seq)
	}
	if highest > 0 && highest < posted {
		s.Log.Warn("the reports restarted below the posted cursor, so sync posts them from the start", "dir", q.dir, "cursor", posted, "highest", highest)
		posted = 0
	}
	sent := 0
	for _, seq := range seqs {
		if seq <= posted {
			continue
		}
		if sent == maxPostsPerRound {
			s.backlog = true
			return nil
		}
		post, err := q.load(s, seq)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil && notApplys(err):
			s.skipped++
			s.Log.Error("an outbox file is not one that apply wrote, so sync skips it", "dir", q.dir, "seq", seq, "err", logText(err), "skipped", s.skipped)
		case err != nil:
			return err
		default:
			sent++
			if _, err := s.send(ctx, fmt.Sprintf("%s file %d", q.dir, seq), q.forGood, func(ctx context.Context) error { return post(ctx, api) }); err != nil {
				return err
			}
		}
		if err := s.side.WriteOwn(q.cursor, strconv.AppendUint(nil, seq, 10), 0o600); err != nil {
			return err
		}
		posted = seq
	}
	return nil
}

func notApplys(err error) bool {
	var refused spool.Reason
	return errors.Is(err, wire.ErrSealed) || errors.Is(err, wire.ErrEnvelope) || errors.Is(err, fs.ErrPermission) || errors.As(err, &refused)
}

// readCursor treats a cursor that does not read as a number as 0, which posts the reports again: a repeat is the same
// report to the coordinator, and a skip would lose it.
func (s *syncd) readCursor(name string) uint64 {
	b, err := s.side.ReadOwn(name, maxCursor)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	n, perr := strconv.ParseUint(string(b), 10, 64)
	if err != nil || perr != nil {
		s.Log.Warn("the posted cursor does not read, so sync posts its reports from the start", "cursor", name, "err", logText(errors.Join(err, perr)))
		return 0
	}
	return n
}

// send makes 1 post within the call timeout and says whether the coordinator took it. A refusal that the coordinator
// itself gave with 1 of forGood is settled, with no error and not taken. Every other failure, out_of_range included, is
// tried again after the kind's backoff, so a host clock that runs ahead delays its reports and never loses them.
func (s *syncd) send(ctx context.Context, what string, forGood []connect.Code, call func(context.Context) error) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, s.t.call)
	defer cancel()
	err := call(cctx)
	if coordinatorSaid(err, forGood...) {
		s.skipped++
		s.Log.Warn("the coordinator refused a post, so sync skips it", "post", what, "err", logText(err), "skipped", s.skipped)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("syncd: post %s: %w", what, err)
	}
	return true, nil
}

func signed(r wire.Sealed) *commonv1.Signed { return &commonv1.Signed{Payload: r.Payload, Sig: r.Sig} }
