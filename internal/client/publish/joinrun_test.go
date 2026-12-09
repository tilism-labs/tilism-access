package publish

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/hostjoin"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/cpace"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// joinTyped is the code that the server of these tests shows, and joinSecret its 8 secret characters, which no document, line
// or file may hold in either spelling.
const (
	joinTyped  = "4F7K-29QD-M3XP"
	joinSecret = "29QDM3XP"
)

type joinCoordinator struct {
	mu    sync.Mutex
	sid   []byte
	ya    []byte
	offer []byte
	side  *cpace.Initiator

	claimErr    error
	claimAnswer ownerv1.HostJoinClaim
	holdWait    bool
	badTa       bool
	waitErr     error
	onWait      func()

	state                    ownerv1.HostJoinState
	ta                       []byte
	claims, answers, cancels int
}

func newJoinCoordinator(t *testing.T, typed string, offer hostanchor.Offer) *joinCoordinator {
	t.Helper()
	code, err := agentdoc.ReadJoinCode([]byte(typed))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hostanchor.EncodeOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	sid := make([]byte, 16)
	_, _ = rand.Read(sid)
	side, ya, err := cpace.Start(cpace.Bound{PRS: code.PRS(), SID: sid, AD: raw})
	if err != nil {
		t.Fatal(err)
	}
	return &joinCoordinator{sid: sid, ya: ya, offer: raw, side: side}
}

func (c *joinCoordinator) Claim(context.Context, string) (*ownerv1.ClaimHostJoinResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claims++
	switch {
	case c.claimErr != nil:
		return nil, c.claimErr
	case c.claimAnswer != 0:
		return &ownerv1.ClaimHostJoinResponse{Claim: c.claimAnswer}, nil
	}
	return &ownerv1.ClaimHostJoinResponse{Claim: ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED, Sid: c.sid, Ya: c.ya, Offer: c.offer}, nil
}

func (c *joinCoordinator) Answer(_ context.Context, req *ownerv1.AnswerHostJoinRequest) (ownerv1.HostJoinState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answers++
	if c.state == 0 {
		ta, err := c.side.Finish(req.GetYb(), req.GetAnswer(), req.GetTb())
		c.state, c.ta = ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED, ta
		if err != nil {
			c.state = ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED
		}
	}
	return ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED, nil
}

func (c *joinCoordinator) Wait(ctx context.Context, _ []byte, _ *ownerv1.HostJoinState) (*ownerv1.WaitHostJoinResponse, error) {
	c.mu.Lock()
	during := c.onWait
	c.onWait = nil
	c.mu.Unlock()
	if during != nil {
		during()
	}
	c.mu.Lock()
	hold, state, ta, waitErr := c.holdWait, c.state, c.ta, c.waitErr
	if c.badTa {
		ta = make([]byte, len(c.ta))
	}
	c.mu.Unlock()
	if waitErr != nil {
		return nil, waitErr
	}
	if hold {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &ownerv1.WaitHostJoinResponse{State: state, Ta: ta}, nil
}

func (c *joinCoordinator) Cancel(context.Context, []byte) (ownerv1.HostJoinState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancels++
	return ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED, nil
}

func (c *joinCoordinator) counts() (claims, answers, cancels int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.claims, c.answers, c.cancels
}

type serverJoinWorld struct {
	*addWorld
	jc    *joinCoordinator
	offer hostanchor.Offer
}

func newServerJoinWorld(t *testing.T, edit func(*hostanchor.Offer)) *serverJoinWorld {
	t.Helper()
	a := newAddWorld(t)
	a.admin.Terminal = false
	offer := a.joinOf(t).Offer
	offer.Hostname = "web1"
	if edit != nil {
		edit(&offer)
	}
	return &serverJoinWorld{addWorld: a, jc: newJoinCoordinator(t, joinTyped, offer), offer: offer}
}

var (
	peekArgs   = JoinArgs{Peek: true, Wait: time.Second, CodeStdin: true}
	answerArgs = JoinArgs{Name: "web1", Addrs: joinAddrs, Wait: time.Second, CodeStdin: true}
	resumeArgs = JoinArgs{Name: "web1", Wait: time.Second}
	cancelArgs = JoinArgs{Name: "web1", Cancel: true}
)

func (w *serverJoinWorld) join(t *testing.T, args JoinArgs, stdin string) JoinResult {
	t.Helper()
	res, err := w.joinIn(t.Context(), args, stdin)
	if err != nil {
		t.Fatalf("Join(%+v): %v", args, err)
	}
	return res
}

func (w *serverJoinWorld) joinIn(ctx context.Context, args JoinArgs, stdin string) (JoinResult, error) {
	p := w.publisher()
	p.joinCoordinatorOverride = w.jc
	p.Admin.In = strings.NewReader(stdin)
	return p.Join(ctx, args)
}

func (w *serverJoinWorld) editRecord(t *testing.T, edit func(*hostjoin.Record)) {
	t.Helper()
	store, err := hostjoin.OpenStore(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	rec := w.record(t)
	edit(&rec)
	if err := store.Write(rec); err != nil {
		t.Fatal(err)
	}
}

func (w *serverJoinWorld) record(t *testing.T) hostjoin.Record {
	t.Helper()
	store, err := hostjoin.OpenStore(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	rec, found, err := store.Read("web1")
	if err != nil || !found {
		t.Fatalf("the join record of web1: %v, found %v", err, found)
	}
	return rec
}

func TestTheStoredAccountCheckIsTheCheckThatAJoinShows(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	stored, err := w.publisher().StoredAccountCheck(t.Context(), w.paths)
	if err != nil {
		t.Fatal(err)
	}
	if peek := w.join(t, peekArgs, joinTyped+"\n"); peek.AccountCheck == "" || stored != peek.AccountCheck {
		t.Errorf("the stored head's account check is %q, and the join shows %q; want 1 check", stored, peek.AccountCheck)
	}
}

func TestAJoinFromThePeekToTheReportHoldsTheCodeInNoDocumentLineOrFile(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte(joinTyped+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	peekFile, answerFile := peekArgs, answerArgs
	peekFile.CodeStdin, peekFile.CodeFile, answerFile.CodeStdin, answerFile.CodeFile = false, codeFile, false, codeFile
	peek := w.join(t, peekFile, "")
	if peek.Stop != "" || peek.Handle != "4F7K" || peek.AccountCheck == "" || peek.Offer == nil || peek.Offer.Verified || peek.Offer.SuggestedName != "web1" || peek.Gets != nil {
		t.Fatalf("the peek is %+v, want the handle, the account check and the unverified offer that suggests web1", peek)
	}
	res := w.join(t, answerFile, "")
	if res.End != JoinEndJoined || res.Offer == nil || !res.Offer.Verified || res.Gets == nil || !res.Gets.HostCert || res.AccountCheck != peek.AccountCheck {
		t.Fatalf("the answering run is %+v (%v), want joined with the verified offer and what the server gets", res, res.Cause)
	}
	if rec := w.record(t); !rec.Approved || rec.End != JoinEndJoined {
		t.Errorf("the record of web1 is approved %v with the end %q, want approved and joined", rec.Approved, rec.End)
	}
	said := fmt.Sprintf("%+v %v %+v %v %s", peek, peek.Cause, res, res.Cause, w.out)
	err := filepath.WalkDir(w.paths.Owner, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own owner state
		said += string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{joinSecret, "29QD-M3XP", strings.ToLower(joinSecret)} {
		if strings.Contains(said, secret) {
			t.Errorf("a result, a line or a file of the owner state holds the code's secret %q", secret)
		}
	}
}

func TestAJoinRunStopsOrEndsAtTheIdOfEachRefusal(t *testing.T) {
	t.Parallel()
	notFound := connect.NewError(connect.CodeNotFound, "no record")
	tests := []struct {
		name        string
		args        JoinArgs
		typed       string
		offer       func(*hostanchor.Offer)
		setup       func(*testing.T, *serverJoinWorld)
		stop        string
		end         string
		reason      string
		waiting     string
		answered    bool
		approved    bool
		beforeClaim bool
	}{
		{name: "a code that does not read", args: peekArgs, typed: "4F7K-29QD", stop: JoinStopBadCode, beforeClaim: true},
		{name: "a peek of a handle with no server", args: peekArgs, setup: func(_ *testing.T, w *serverJoinWorld) { w.jc.claimErr = notFound }, stop: "no-server"},
		{name: "an answer to a handle with no server", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) { w.jc.claimErr = notFound }, end: "no-server"},
		{name: "a code that another account is entering", args: peekArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimAnswer = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_IN_USE
		}, stop: "in-use"},
		{name: "a code that another account answered", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimAnswer = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_USED
		}, end: "used"},
		{name: "a code that this account claimed twice", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimAnswer = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_CLAIMED_TWICE
		}, end: "claimed-twice"},
		{name: "an account with 10 joins waiting", args: peekArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimAnswer = ownerv1.HostJoinClaim_HOST_JOIN_CLAIM_TOO_MANY_JOINS
		}, stop: JoinStopTooManyJoins},
		{name: "an empty miss bucket", args: peekArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimErr = connect.NewError(connect.CodeResourceExhausted, "bucket")
		}, stop: JoinStopTooMany},
		{name: "a run with no code for a name with no record", args: resumeArgs, stop: JoinStopNoRecord},
		{name: "a service that fails the wait after the answer", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.waitErr = connect.NewError(connect.CodeUnavailable, "down")
		}, stop: JoinStopService, answered: true},
		{name: "a service that is down", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.jc.claimErr = connect.NewError(connect.CodeUnavailable, "down")
		}, stop: JoinStopService},
		{name: "a code whose secret this device answered for another name", args: answerArgs, setup: func(t *testing.T, w *serverJoinWorld) {
			web3 := answerArgs
			web3.Name, web3.Wait, w.jc.holdWait = "web3", 50*time.Millisecond, true
			if res := w.join(t, web3, joinTyped+"\n"); res.Waiting != JoinWaitAnswer {
				t.Fatalf("the answer for web3 is %+v (%v), want the wait for the answer", res, res.Cause)
			}
			w.jc.answers = 0
		}, end: "tried", beforeClaim: true},
		{name: "a peek of an offer that is not of the format", args: peekArgs, setup: func(_ *testing.T, w *serverJoinWorld) { w.jc.offer = []byte("{}") },
			stop: JoinOfferRefused, reason: JoinReasonFormat},
		{name: "an offer whose host key another server holds", args: answerArgs, setup: func(t *testing.T, w *serverJoinWorld) {
			w.saveStore(t, hosts.Hosts{"web9": {Key: lineOf(w.offer.HostPub), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}})
		}, end: JoinOfferRefused, reason: JoinReasonHostKey},
		{name: "a Ta that is not the server's", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) { w.jc.badTa = true }, end: "mismatch", answered: true},
		{name: "a code that the server's side does not match", args: answerArgs, typed: "4F7K-AB12-CD34", end: "wrong-code", answered: true},
		{name: "a server whose sshd lets no root login in", args: answerArgs, offer: func(o *hostanchor.Offer) {
			o.RootLogin, o.RootLoginWhy = hostanchor.RootBlocked, "AllowUsers aarajh"
		}, end: JoinEndRootBlocked, answered: true},
		{name: "a server with no KRL listing", args: answerArgs, offer: func(o *hostanchor.Offer) { o.KRLListing = false },
			end: JoinOfferRefused, reason: JoinReasonKRLListing, answered: true},
		{name: "a server with --ca whose routine CA key the head holds", args: JoinArgs{Name: "web1", Addrs: joinAddrs, Wait: time.Second, CodeStdin: true, CAChoice: CAChoice{CA: true}},
			setup: func(t *testing.T, w *serverJoinWorld) {
				w.offer.CA = heldCAKeys(t, w.addWorld)
				w.jc = newJoinCoordinator(t, joinTyped, w.offer)
			}, end: JoinOfferRefused, reason: JoinReasonCAKeyInUse, answered: true},
		{name: "a server below the build floor", args: answerArgs, offer: func(o *hostanchor.Offer) { o.Build = "v0.0.9" }, end: JoinEndOldBuild, answered: true},
		{name: "a server that only the root account reaches, with no install user and with break-glass keys", args: answerArgs,
			offer: func(o *hostanchor.Offer) { o.RootLogin, o.InstallUser = hostanchor.RootAccount, "" },
			setup: func(t *testing.T, w *serverJoinWorld) {
				w.writePolicy(t, addPolicy+"break_glass: ["+emergencyKey(t)+"]\n")
			},
			end: JoinEndNoBreakGlass, answered: true},
		{name: "a policy.yaml that names the server while the head does not", args: answerArgs,
			setup: func(t *testing.T, w *serverJoinWorld) { w.writePolicy(t, enrolFile) }, end: JoinNameTaken, answered: true},
		{name: "an answer whose anchor is not the one that the publish makes now", args: answerArgs, setup: func(t *testing.T, w *serverJoinWorld) {
			w.jc.onWait = func() {
				w.editRecord(t, func(rec *hostjoin.Record) {
					anchor, err := hostanchor.Decode(rec.Anchor)
					if err == nil {
						anchor.Version++
						rec.Anchor, err = hostanchor.Encode(anchor)
					}
					if err != nil {
						t.Error(err)
					}
				})
			}
		}, end: JoinEndPublishRefused, answered: true},
		{name: "a record that lapses during the last poll", args: answerArgs, setup: func(t *testing.T, w *serverJoinWorld) {
			w.jc.onWait = func() { w.editRecord(t, func(rec *hostjoin.Record) { rec.AnsweredAt -= 931 }) }
		}, end: "expired", answered: true},
		{name: "a server whose report refuses its first document", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.co.reports = map[string]func(*hostreport.AppliedReport){"web1": func(r *hostreport.AppliedReport) {
				r.Rejected = hostreport.Rejection{Hash: r.Hash, Text: "tlmaccess-root can't log in", Version: r.Version}
			}}
		}, end: JoinEndApplyRefused, answered: true, approved: true},
		{name: "a server that does not report within --wait-s", args: answerArgs, setup: func(_ *testing.T, w *serverJoinWorld) {
			w.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
		}, waiting: JoinWaitReport, answered: true, approved: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newServerJoinWorld(t, tc.offer)
			if tc.setup != nil {
				tc.setup(t, w)
			}
			started := time.Now()
			res := w.join(t, tc.args, cmp.Or(tc.typed, joinTyped)+"\n")
			_, answers, cancels := w.jc.counts()
			if res.Stop != tc.stop || res.End != tc.end || res.Reason != tc.reason || res.Waiting != tc.waiting || (answers > 0) != tc.answered || res.Answered != tc.answered {
				t.Errorf("the run is %+v (%v) with %d answers, want the stop %q, the end %q, the reason %q, the wait %q and an answer sent %v",
					res, res.Cause, answers, tc.stop, tc.end, tc.reason, tc.waiting, tc.answered)
			}
			if res.AccountCheck == "" && !tc.beforeClaim {
				t.Errorf("the run is %+v, want the account check of the head that it followed", res)
			}
			if tc.waiting == JoinWaitReport && time.Since(started) > 30*time.Second {
				t.Errorf("the run waited %v for the report, want --wait-s", time.Since(started))
			}
			if tc.answered && (tc.end != "" || tc.waiting != "") {
				if rec := w.record(t); string(rec.End) != tc.end || rec.Approved != tc.approved || (tc.approved && cancels > 0) {
					t.Errorf("the record of web1 ends at %q, approved %v, with %d cancels, want %q, approved %v and no cancel past the approval",
						rec.End, rec.Approved, cancels, tc.end, tc.approved)
				}
			}
		})
	}
}

func TestAJoinWhoseKeyDocumentFailedFinishesInTheRunWithNoCode(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	down := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
		return nil, errors.New("the key document upload is down")
	}
	w.co.answerHostKey.Store(&down)
	res := w.join(t, answerArgs, joinTyped+"\n")
	if res.Stop != JoinStopService || !w.record(t).Approved || w.hostStore(t)["web1"].KeyDoc != nil {
		t.Fatalf("the run is %+v (%v) and approved %v, want the stop service, approved, and no key document kept", res, res.Cause, w.record(t).Approved)
	}
	if res := w.join(t, cancelArgs, ""); res.Waiting != JoinWaitReport || res.End != "" {
		t.Errorf("a cancel of the approved join is %+v, want the record's wait for the report", res)
	}
	claims, answers, _ := w.jc.counts()
	if res := w.join(t, answerArgs, joinTyped+"\n"); res.Stop != JoinNameTaken {
		t.Errorf("a code for the approved join is %+v, want the stop name-taken", res)
	}
	if c, a, _ := w.jc.counts(); c != claims || a != answers {
		t.Errorf("a code for the approved join sent %d claims and %d answers, want none", c-claims, a-answers)
	}
	w.co.answerHostKey.Store(nil)
	res = w.join(t, resumeArgs, "")
	if res.Waiting != JoinWaitReport || res.Stop != "" || w.hostStore(t)["web1"].KeyDoc == nil {
		t.Errorf("the run with no code is %+v (%v), want the wait for the report with the key document kept", res, res.Cause)
	}
	if _, _, cancels := w.jc.counts(); cancels != 0 {
		t.Errorf("the service took %d cancels, want none past the approval", cancels)
	}
}

func TestAnAddressThatAnotherJoinTookEndsTheJoinAtTheApproval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		duringWait bool
	}{
		{name: "the run with no code after the answering run waited"},
		{name: "the answering run, during whose wait web2 joins", duringWait: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newServerJoinWorld(t, nil)
			web1 := w.jc
			joinWeb2 := func() {
				hostKey, _ := ed25519Signer(t)
				reportKey, _ := p384Signer(t)
				offer2 := w.offer
				offer2.Hostname, offer2.HostPub, offer2.ReportPub = "web2", hostKey.PublicKey(), reportKey.PublicKey()
				const typed2 = "7K4F-HJ56-KM78"
				w.jc = newJoinCoordinator(t, typed2, offer2)
				web2 := answerArgs
				web2.Name = "web2"
				if res := w.join(t, web2, typed2+"\n"); res.Stop != "" || !w.headHas("web2") {
					t.Errorf("the join of web2 is %+v (%v), want one that published web2", res, res.Cause)
				}
				w.jc = web1
			}
			var res JoinResult
			if tc.duringWait {
				web1.onWait = joinWeb2
				res = w.join(t, answerArgs, joinTyped+"\n")
			} else {
				web1.holdWait = true
				waiting := answerArgs
				waiting.Wait = 50 * time.Millisecond
				if res := w.join(t, waiting, joinTyped+"\n"); res.Waiting != JoinWaitAnswer {
					t.Fatalf("the answering run of web1 is %+v (%v), want the wait for the answer", res, res.Cause)
				}
				joinWeb2()
				web1.holdWait = false
				res = w.join(t, resumeArgs, "")
			}
			want := joinAddrs[0] + " is held by web2."
			if _, _, cancels := web1.counts(); res.End != JoinAddrTaken || res.Detail != want || cancels != 1 || w.headHas("web1") {
				t.Errorf("the run of web1 is %+v (%v) with %d cancels, want the end addr-taken with %q, 1 cancel and no publish", res, res.Cause, cancels, want)
			}
		})
	}
}

func TestACancelDuringTheApprovalWaitsAndLeavesThePublishedJoin(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	during := make(chan JoinResult, 1)
	hook := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		res, err := w.joinIn(ctx, cancelArgs, "")
		if err != nil {
			res.Cause = err
		}
		select {
		case during <- res:
		default:
		}
	}
	w.co.onPublish.Store(&hook)
	res := w.join(t, answerArgs, joinTyped+"\n")
	w.co.onPublish.Store(nil)
	cancelled := <-during
	if _, _, cancels := w.jc.counts(); res.End != JoinEndJoined || cancelled.End != "" || cancels != 0 {
		t.Fatalf("the run is %+v (%v), and the cancel during it %+v (%v) with %d cancels sent, want joined, a cancel that ended nothing and none sent",
			res, res.Cause, cancelled, cancelled.Cause, cancels)
	}
	if after := w.join(t, cancelArgs, ""); after.End != JoinEndJoined {
		t.Errorf("the cancel after the run is %+v, want the record's joined", after)
	}
}

func TestAServerThatWasRemovedJoinsAgainByCode(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	w.writePolicy(t, "hosts: {}\n")
	if res := w.join(t, answerArgs, joinTyped+"\n"); res.End != JoinEndJoined {
		t.Fatalf("the first join is %+v (%v), want joined", res, res.Cause)
	}
	w.markRolledBack(t)
	w.admin.In, w.admin.Terminal = strings.NewReader("y\n"), true
	if err := w.remove(t, false); err != nil || w.headHas("web1") {
		t.Fatalf("host remove web1: %v, and the head names web1 %v", err, w.headHas("web1"))
	}
	w.admin.Terminal = false
	const typed2 = "7K4F-HJ56-KM78"
	w.jc = newJoinCoordinator(t, typed2, w.offer)
	if res := w.join(t, answerArgs, typed2+"\n"); res.End != JoinEndJoined || !w.headHas("web1") {
		t.Errorf("the join again is %+v (%v), want joined with web1 published", res, res.Cause)
	}
}

func TestAServerRemovedDuringTheWaitForItsReportJoinsAgainByCode(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	w.writePolicy(t, "hosts: {}\n")
	w.co.reports = map[string]func(*hostreport.AppliedReport){"web1": nil}
	if res := w.join(t, answerArgs, joinTyped+"\n"); res.Waiting != JoinWaitReport || !w.record(t).Approved {
		t.Fatalf("the first join is %+v (%v), want the wait for the report with the record approved", res, res.Cause)
	}
	w.markRolledBack(t)
	w.admin.In, w.admin.Terminal = strings.NewReader("y\n"), true
	if err := w.remove(t, false); err != nil || w.headHas("web1") {
		t.Fatalf("host remove web1: %v, and the head names web1 %v", err, w.headHas("web1"))
	}
	w.admin.Terminal = false
	w.co.reports = nil
	const typed2 = "7K4F-HJ56-KM78"
	w.jc = newJoinCoordinator(t, typed2, w.offer)
	if res := w.join(t, answerArgs, typed2+"\n"); res.End != JoinEndJoined || !w.headHas("web1") {
		t.Errorf("the join again is %+v (%v), want joined with web1 published", res, res.Cause)
	}
}

func TestAPublishOfTheNameIsTheJoinsOnlyWithItsReportKey(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	if res := w.join(t, answerArgs, joinTyped+"\n"); res.End != JoinEndJoined {
		t.Fatalf("the join is %+v (%v), want joined", res, res.Cause)
	}
	reportKey, _ := p384Signer(t)
	other := w.offer
	other.ReportPub = reportKey.PublicKey()
	for _, tc := range []struct {
		name  string
		offer hostanchor.Offer
		mine  bool
	}{
		{"this join's offer", w.offer, true},
		{"another server's offer for the name", other, false},
	} {
		_, _, mine, err := w.publisher().joinPublished(t.Context(), hostjoin.Joined{Name: "web1", Offer: tc.offer})
		if err != nil || mine != tc.mine {
			t.Errorf("%s: the publish is the join's %v (%v), want %v", tc.name, mine, err, tc.mine)
		}
	}
}

func TestARunAfterACrashPastThePublishApprovesTheJoin(t *testing.T) {
	t.Parallel()
	w := newServerJoinWorld(t, nil)
	store, err := hostjoin.OpenStore(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	atPublish := make(chan hostjoin.Record, 1)
	hook := func() {
		rec, _, _ := store.Read("web1")
		select {
		case atPublish <- rec:
		default:
		}
	}
	w.co.onPublish.Store(&hook)
	if res := w.join(t, answerArgs, joinTyped+"\n"); res.End != JoinEndJoined {
		t.Fatalf("the join is %+v (%v), want joined", res, res.Cause)
	}
	w.co.onPublish.Store(nil)
	rec := <-atPublish
	if rec.Approved || !rec.Confirmed {
		t.Fatalf("the record at the publish is approved %t and confirmed %t, want a confirmed one", rec.Approved, rec.Confirmed)
	}
	if err := store.Write(rec); err != nil {
		t.Fatal(err)
	}
	res := w.join(t, resumeArgs, "")
	if _, _, cancels := w.jc.counts(); res.Waiting != JoinWaitReport || res.End != "" || res.Stop != "" || cancels != 0 || !w.record(t).Approved {
		t.Errorf("the run after the crash is %+v (%v) with %d cancels and the record approved %t, want the wait for the report, no cancel and approved",
			res, res.Cause, cancels, w.record(t).Approved)
	}
}

func TestACancelEndsOnlyAJoinBeforeTheApproval(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		offer   func(*hostanchor.Offer)
		setup   func(*testing.T, *serverJoinWorld)
		end     string
		detail  string
		cancels int
	}{
		{name: "no record", end: "cancelled"},
		{name: "a join that waits for the confirmation", setup: func(t *testing.T, w *serverJoinWorld) {
			w.jc.holdWait = true
			args := answerArgs
			args.Wait = 50 * time.Millisecond
			if res := w.join(t, args, joinTyped+"\n"); res.Waiting != JoinWaitAnswer || !res.Answered || res.Offer == nil || res.Offer.Verified {
				t.Fatalf("the answering run is %+v (%v), want the wait for the answer, answered, with the offer unverified", res, res.Cause)
			}
		}, end: "cancelled", cancels: 1},
		{name: "a join that ended", setup: func(t *testing.T, w *serverJoinWorld) {
			if res := w.join(t, answerArgs, joinTyped+"\n"); res.End != JoinEndJoined {
				t.Fatalf("the answering run is %+v (%v), want joined", res, res.Cause)
			}
		}, end: JoinEndJoined},
		{name: "a join that ended with a detail", offer: func(o *hostanchor.Offer) { o.RootLogin, o.RootLoginWhy = hostanchor.RootBlocked, "AllowUsers aarajh" },
			setup: func(t *testing.T, w *serverJoinWorld) {
				if res := w.join(t, answerArgs, joinTyped+"\n"); res.End != JoinEndRootBlocked {
					t.Fatalf("the answering run is %+v (%v), want root-blocked", res, res.Cause)
				}
			}, end: JoinEndRootBlocked, detail: `It says "AllowUsers aarajh". Add tlmaccess-root there, then add web1 again.`, cancels: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newServerJoinWorld(t, tc.offer)
			if tc.setup != nil {
				tc.setup(t, w)
			}
			res := w.join(t, cancelArgs, "")
			if _, _, cancels := w.jc.counts(); res.End != tc.end || res.Detail != tc.detail || res.Stop != "" || cancels != tc.cancels {
				t.Errorf("the cancel is %+v (%v) with %d cancels sent, want the end %q with the detail %q and %d", res, res.Cause, cancels, tc.end, tc.detail, tc.cancels)
			}
		})
	}
}

func TestACAStopKeepsTheJoinAndTheRunAfterItPublishesTheNewChoice(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		custody string
		stop    string
		then    CAChoice
	}{
		{name: "an offer with no routine CA key", stop: JoinStopNoCAKey},
		{name: "an offer whose key is in a file", custody: hostreport.CustodyFile, stop: JoinStopCAKeyInFile, then: CAChoice{CA: true, NoTPM: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var k hostreport.CAKeys
			if tc.custody != "" {
				k = caKeysOf(t, tc.custody)
			}
			w := newServerJoinWorld(t, func(o *hostanchor.Offer) { o.CA = k })
			args := answerArgs
			args.CAChoice = CAChoice{CA: true}
			policies := len(w.co.requests)
			res := w.join(t, args, joinTyped+"\n")
			if _, _, cancels := w.jc.counts(); res.Stop != tc.stop || res.Gets == nil || !res.Gets.RoutineCA || cancels != 0 || len(w.co.requests) != policies || w.record(t).Approved {
				t.Fatalf("the answering run is %+v (%v) with %d cancels and %d policies, want the stop %q with gets and none of either", res, res.Cause, cancels, len(w.co.requests)-policies, tc.stop)
			}
			if tc.stop == JoinStopNoCAKey && !strings.Contains(res.Cause.Error(), "tilism ca host web1") {
				t.Errorf("the stop's line is %q, want it to name tilism ca host web1", res.Cause)
			}
			then := resumeArgs
			then.CAChoice = tc.then
			if res := w.join(t, then, ""); res.End != JoinEndJoined || res.Gets == nil || res.Gets.RoutineCA != tc.then.CA {
				t.Fatalf("the run after the stop is %+v (%v), want joined with routine_ca %v", res, res.Cause, tc.then.CA)
			}
			if doc := w.headDoc(t); (doc.CAHost.Name == "web1") != tc.then.CA {
				t.Errorf("the head names %q as the CA's host, want web1: %v", doc.CAHost.Name, tc.then.CA)
			}
		})
	}
}

func TestAJoinsGetsSayWhatItsPublishDidToTheCA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		ca             bool
		moveDuring     bool
		rerun, rerunCA bool
		wantFrom       string
	}{
		{name: "a join with --ca during whose wait the CA moves to ca2", ca: true, moveDuring: true, wantFrom: "ca2"},
		{name: "an approval with --ca, and a run after it without", ca: true, rerun: true, wantFrom: "ca1"},
		{name: "an approval without --ca, and a run after it with", rerun: true, rerunCA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newServerJoinWorld(t, func(o *hostanchor.Offer) { o.CA = caKeysOf(t, hostreport.CustodyTPM) })
			moveTo := func(name string) {
				m := caMove(t)
				m.Name = name
				w.writePolicy(t, "hosts: {}\n")
				if err := w.moveCA(t, m); err != nil {
					t.Errorf("moving the CA to %s: %v", name, err)
				}
				w.writePolicy(t, addPolicy)
			}
			moveTo("ca1")
			if tc.moveDuring {
				w.jc.onWait = func() { moveTo("ca2") }
			}
			down := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
				return nil, errors.New("the key document upload is down")
			}
			if tc.rerun {
				w.co.answerHostKey.Store(&down)
			}
			args := answerArgs
			args.CAChoice = CAChoice{CA: tc.ca}
			res := w.join(t, args, joinTyped+"\n")
			if tc.rerun {
				if res.Stop != JoinStopService {
					t.Fatalf("the answering run is %+v (%v), want the stop service", res, res.Cause)
				}
				w.co.answerHostKey.Store(nil)
				then := resumeArgs
				then.CAChoice = CAChoice{CA: tc.rerunCA}
				res = w.join(t, then, "")
			}
			if res.Gets == nil || res.Gets.RoutineCA != tc.ca || res.Gets.CAMovesFrom != tc.wantFrom {
				t.Errorf("the run is %+v (%v), want routine_ca %v and ca_moves_from %q", res, res.Cause, tc.ca, tc.wantFrom)
			}
		})
	}
}
