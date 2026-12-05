package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type joinRequestFake struct {
	mu       sync.Mutex
	stored   *ownerv1.StoredJoinRequest
	answers  int
	cancels  []ownerv1.CancelReason
	onAnswer func(*ownerv1.StoredJoinRequest)
	down     bool
}

func (j *joinRequestFake) fail() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.down = true
}

func (j *joinRequestFake) edit(change func(*ownerv1.StoredJoinRequest)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	change(j.stored)
}

func (j *joinRequestFake) drop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.stored = nil
}

func (j *joinRequestFake) snapshot() (answers int, cancels []ownerv1.CancelReason, stored *ownerv1.StoredJoinRequest) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.answers, append([]ownerv1.CancelReason(nil), j.cancels...), proto.CloneOf(j.stored)
}

func (j *joinRequestFake) held(id string) (*ownerv1.StoredJoinRequest, error) {
	if j == nil || j.stored == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
	r, err := agentdoc.DecodeJoinRequest(j.stored.GetRequest().GetPayload())
	if err != nil || r.RequestID != id {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
	return j.stored, nil
}

func (f *coordinatorFake) GetJoinRequest(_ context.Context, req *ownerv1.GetJoinRequestRequest) (*ownerv1.GetJoinRequestResponse, error) {
	j := f.joinRuns
	if j == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.down {
		return nil, connect.NewError(connect.CodeUnavailable, "the service is down")
	}
	stored, err := j.held(req.GetRequestId())
	if err != nil {
		return nil, err
	}
	return &ownerv1.GetJoinRequestResponse{Request: proto.CloneOf(stored)}, nil
}

func (f *coordinatorFake) AnswerJoinRequest(_ context.Context, req *ownerv1.AnswerJoinRequestRequest) (*ownerv1.AnswerJoinRequestResponse, error) {
	j := f.joinRuns
	if j == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	stored, err := j.held(req.GetRequestId())
	if err != nil {
		return nil, err
	}
	j.answers++
	switch {
	case stored.Answer == nil && stored.GetState() == ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN:
		stored.Answer, stored.State = bytes.Clone(req.GetAnswer()), ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED
		if j.onAnswer != nil {
			j.onAnswer(stored)
		}
		state := stored.GetState()
		return &ownerv1.AnswerJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, State: &state}, nil
	case bytes.Equal(stored.Answer, req.GetAnswer()):
		state := stored.GetState()
		return &ownerv1.AnswerJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, State: &state}, nil
	}
	return &ownerv1.AnswerJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: ownerv1.Refusal_REFUSAL_STALE.Enum()}, nil
}

func (f *coordinatorFake) CancelJoinRequest(_ context.Context, req *ownerv1.CancelJoinRequestRequest) (*ownerv1.CancelJoinRequestResponse, error) {
	j := f.joinRuns
	if j == nil {
		return nil, connect.NewError(connect.CodeNotFound, "no such join request")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	stored, err := j.held(req.GetRequestId())
	if err != nil {
		return nil, err
	}
	j.cancels = append(j.cancels, req.GetReason())
	stored.State = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_CANCELLED
	return &ownerv1.CancelJoinRequestResponse{State: stored.GetState()}, nil
}

type joiner struct {
	req   agentdoc.JoinRequest
	key   ssh.PublicKey
	nonce []byte
}

const joinerLabel = "tablet"

var joinerNonce = bytes.Repeat([]byte{0x44}, agentdoc.NonceSize)

// joinRequestOf is a join request of [joinerLabel] that names head, edited by edit before it commits to its N and signs. The commitment is
// computed here with the framing of S() written out, so that it holds the approver's check to the spec and not to itself.
func (w *inviteWorld) joinRequestOf(t *testing.T, head policydoc.Parsed, edit func(*agentdoc.JoinRequest)) (*ownerv1.StoredJoinRequest, joiner) {
	t.Helper()
	return w.joinRequestSignedBy(t, head, edit, nil)
}

func (w *inviteWorld) joinRequestSignedBy(t *testing.T, head policydoc.Parsed, edit func(*agentdoc.JoinRequest), signedBy ssh.Signer) (*ownerv1.StoredJoinRequest, joiner) {
	t.Helper()
	stored, req := w.signedJoinRequest(t, head, func(r *agentdoc.JoinRequest) {
		r.Label = joinerLabel
		if edit != nil {
			edit(r)
		}
		r.Commit = commitOf(t, *r, joinerNonce)
	}, signedBy)
	key, err := names.KeyLine(req.Key)
	if err != nil {
		t.Fatal(err)
	}
	return stored, joiner{req: req, key: key, nonce: joinerNonce}
}

func commitOf(t *testing.T, r agentdoc.JoinRequest, nonce []byte) string {
	t.Helper()
	key, err := names.KeyLine(r.Key)
	if err != nil {
		t.Fatal(err)
	}
	head, err := policydoc.ParseHash(r.Head)
	if err != nil {
		t.Fatal(err)
	}
	var extra []byte
	for _, f := range [][]byte{key.Marshal(), head[:]} {
		extra = binary.BigEndian.AppendUint32(extra, uint32(len(f))) //nolint:gosec // G115: a key line and a hash
		extra = append(extra, f...)
	}
	commit, err := agentdoc.Commitment(agentdoc.FlowDeviceSignin, r.Tenant, r.RequestID, nonce, extra)
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

func (w *inviteWorld) joinerReveals(t *testing.T, n []byte) {
	t.Helper()
	w.co.joinRuns.edit(func(s *ownerv1.StoredJoinRequest) {
		if s.Answer == nil {
			t.Fatal("the new device reveals before any answer")
		}
		s.Reveal, s.State = bytes.Clone(n), ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED
	})
}

func (w *inviteWorld) shownCode(t *testing.T, j joiner) string {
	t.Helper()
	_, _, stored := w.co.joinRuns.snapshot()
	code, err := agentdoc.SigninCode(tenant, j.req.RequestID, j.key, j.nonce, stored.GetAnswer(), j.req.Head)
	if err != nil {
		t.Fatal(err)
	}
	return join.FormatCode(code) + "\n"
}

func (w *inviteWorld) approveRequest(t *testing.T, label string, j joiner, in string, set func(*RequestArgs)) (RequestResult, error) {
	t.Helper()
	args := RequestArgs{Label: label, RequestID: j.req.RequestID}
	if set != nil {
		set(&args)
	}
	w.in.type_(in)
	return w.publisher().ApproveJoinRequest(w.context(t), args)
}

func typedRequestCode(a *RequestArgs) { a.CodeStdin = true }
func rejected(a *RequestArgs)         { a.Reject = true }
func notMe(a *RequestArgs)            { a.NotMe = true }

func (w *inviteWorld) answeredAndRevealed(t *testing.T, j joiner, n []byte) {
	t.Helper()
	if res, err := w.approveRequest(t, j.req.Label, j, "", nil); err != nil || res.Waiting != RequestWaitReveal {
		t.Fatalf("the first run returned %+v, %v, want the wait for the reveal\n%s", res, err, w.out)
	}
	w.joinerReveals(t, n)
}

func (w *inviteWorld) publishedRun(t *testing.T, j joiner) {
	t.Helper()
	w.answeredAndRevealed(t, j, j.nonce)
	if res, err := w.approveRequest(t, j.req.Label, j, w.shownCode(t, j), typedRequestCode); err != nil || res.End != DeviceEndJoined {
		t.Fatalf("the run that matches returned %+v, %v, want the end joined", res, err)
	}
}

var otherRequestID = strings.Repeat("3e", 16)

func (w *inviteWorld) plantKept(t *testing.T, requestID string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.JoinRequestPinsDir, requestID+".kept"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *inviteWorld) plantKeptRequest(t *testing.T, requestID string, kept *ownerv1.StoredJoinRequest) {
	t.Helper()
	raw, err := proto.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	w.plantKept(t, requestID, raw)
}

func (w *inviteWorld) confirmCodeOf(t *testing.T, j joiner) string {
	t.Helper()
	pins, err := join.OpenRequestPins(w.paths.Owner, w.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	answer, err := pins.Answer(j.req.RequestID, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := agentdoc.ConfirmCode(tenant, j.req.RequestID, j.key, j.nonce, answer, j.req.Head)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

func confirmed(t *testing.T, w *inviteWorld, j joiner, res RequestResult) {
	t.Helper()
	want := w.confirmCodeOf(t, j)
	if res.Confirm == nil || res.Confirm.Text != join.FormatCode(want) || !strings.HasSuffix(res.Confirm.Payload, ":confirm:"+want) {
		t.Errorf("the confirmation is %+v, want %s and its payload", res.Confirm, want)
	}
	if got := adminLine(w.headDoc(t), j.req.Label); got != j.req.Key {
		t.Errorf("the head gives %s the admin key %q, want the request's", j.req.Label, got)
	}
}

func TestTheJoinRequestApproverRunsTheApproversStepsInOrder(t *testing.T) {
	t.Parallel()
	wrong := "AAAA-AAAA\n"
	tests := []struct {
		name    string
		edit    func(r *agentdoc.JoinRequest, head policydoc.Parsed, now time.Time)
		label   string
		before  func(t *testing.T, w *inviteWorld, j joiner)
		last    func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error)
		wantErr string
		wantEnd string
		answers int
		cancels []ownerv1.CancelReason
		kept    bool
		again   bool
		blocked bool
		check   func(t *testing.T, w *inviteWorld, j joiner, res RequestResult)
	}{
		{name: "a request whose signature fails answers nothing", wantErr: "does not verify",
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				other, _ := ed25519Signer(t)
				signed, _ := w.signedJoinRequest(t, w.followed(t), func(r *agentdoc.JoinRequest) { *r = j.req }, other)
				w.co.joinRuns.edit(func(s *ownerv1.StoredJoinRequest) { s.Request = signed.GetRequest() })
			}},
		{name: "a LABEL other than the request's keeps and answers nothing", label: "laptop", wantErr: "names another device"},
		{name: "a kept request_id with other bytes after a restart is Stale", wantErr: "not the one that this device answered", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				if res, err := w.approveRequest(t, j.req.Label, j, "", nil); err != nil || res.Waiting != RequestWaitReveal {
					t.Fatalf("the first run returned %+v, %v", res, err)
				}
				other, _ := w.joinRequestOf(t, w.followed(t), func(r *agentdoc.JoinRequest) { r.TS-- })
				w.co.joinRuns.edit(func(s *ownerv1.StoredJoinRequest) { proto.Reset(s); proto.Merge(s, other) })
			}},
		{name: "a kept answer in another spelling than a run writes is refused and nothing is answered again", wantErr: "is not one that a run writes", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				if res, err := w.approveRequest(t, j.req.Label, j, "", nil); err != nil || res.Waiting != RequestWaitReveal {
					t.Fatalf("the first run returned %+v, %v", res, err)
				}
				file := filepath.Join(w.paths.Owner, localstate.JoinRequestPinsDir, j.req.RequestID+".answer")
				if err := os.WriteFile(file, []byte(strings.Repeat("A", 2*agentdoc.NonceSize)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a request named after an invite that this device pinned is answered, and the invite's pin is left alone", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				pins, err := join.OpenPins(w.paths.Owner, w.clock.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := pins.Pin(j.req.RequestID, []byte("an invite's join"), w.clock.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			},
			check: func(t *testing.T, w *inviteWorld, j joiner, res RequestResult) {
				if res.Waiting != RequestWaitReveal {
					t.Errorf("the run returned %+v, want the wait for the reveal", res)
				}
				if n, err := os.ReadDir(filepath.Join(w.paths.Owner, localstate.InvitePinsDir)); err != nil || len(n) != 1 {
					t.Errorf("the invite pins hold %d files, %v, want the invite's pin alone", len(n), err)
				}
			}},
		{name: "a ts 631 seconds behind is Window and asks for no code", wantErr: "outside the clock window", kept: true,
			edit: func(r *agentdoc.JoinRequest, _ policydoc.Parsed, now time.Time) { r.TS = uint64(now.Unix() - 631) }}, //nolint:gosec // G115: the test clock is after 1970
		{name: "a request on another head is Head and asks for no code", wantErr: "another policy", kept: true,
			edit: func(r *agentdoc.JoinRequest, _ policydoc.Parsed, _ time.Time) {
				r.Head = "sha256:" + strings.Repeat("2f", 32)
			}},
		{name: "a label that an admin key holds is Invalid and answers nothing", wantErr: "does not fit the policy", kept: true,
			edit: func(r *agentdoc.JoinRequest, head policydoc.Parsed, _ time.Time) {
				for _, k := range head.Doc().AdminKeys.All() {
					r.Label = k.Label
				}
			}},
		{name: "a request that another device answered stops and says approve there", wantEnd: DeviceEndApproveElsewhere, kept: true,
			before: func(t *testing.T, w *inviteWorld, _ joiner) {
				w.co.joinRuns.edit(func(s *ownerv1.StoredJoinRequest) {
					s.Answer, s.State = bytes.Repeat([]byte{7}, agentdoc.NonceSize), ownerv1.JoinRequestState_JOIN_REQUEST_STATE_ANSWERED
				})
			}},
		{name: "an N that misses the commit cancels and shows nothing", wantErr: "does not meet", answers: 1, kept: true,
			cancels: []ownerv1.CancelReason{ownerv1.CancelReason_CANCEL_REASON_MISMATCH},
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.answeredAndRevealed(t, j, bytes.Repeat([]byte{0x45}, agentdoc.NonceSize))
			}},
		{name: "3 codes that differ cancel with Mismatch and publish nothing", wantEnd: DeviceEndMismatch, answers: 1, kept: true,
			cancels: []ownerv1.CancelReason{ownerv1.CancelReason_CANCEL_REASON_MISMATCH},
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.answeredAndRevealed(t, j, j.nonce)
				for range 2 {
					if res, err := w.approveRequest(t, j.req.Label, j, wrong, typedRequestCode); err != nil || res.CodeResult != DeviceCodeDiffers {
						t.Fatalf("a code that differs returned %+v, %v", res, err)
					}
				}
			},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, wrong, typedRequestCode)
			}},
		{name: "a Reject cancels at once with OWNER", wantEnd: DeviceEndCancelled,
			cancels: []ownerv1.CancelReason{ownerv1.CancelReason_CANCEL_REASON_OWNER},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", rejected)
			}},
		{name: "an I didn't do this blocks the identity by the request_id and ends the run with no cancel of its own", wantEnd: RequestEndBlocked, blocked: true,
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", notMe)
			}},
		{name: "an I didn't do this on a request that the service says is approved blocks nothing", wantErr: "approved already",
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.co.joinRuns.edit(func(s *ownerv1.StoredJoinRequest) { s.State = ownerv1.JoinRequestState_JOIN_REQUEST_STATE_APPROVED })
			},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", notMe)
			}},
		{name: "an I didn't do this after the device was published blocks nothing and says it was approved", wantErr: "approved already", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) { w.publishedRun(t, j) },
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", notMe)
			}},
		{name: "the code that matches publishes the device and only then shows the confirmation code", wantEnd: DeviceEndJoined, answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.answeredAndRevealed(t, j, j.nonce)
				if res, err := w.approveRequest(t, j.req.Label, j, "", nil); err != nil || res.Waiting != DeviceWaitCode || res.Confirm != nil {
					t.Fatalf("the run before the code returned %+v, %v, want the wait for the code with no confirmation", res, err)
				}
			},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, w.shownCode(t, j), typedRequestCode)
			},
			check: confirmed},
		{name: "a rerun after the run's 630 seconds shows the same confirmation code and signs nothing", wantEnd: DeviceEndJoined, again: true, answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.clock.advance(631 * time.Second)
			},
			check: confirmed},
		{name: "a rerun after the service dropped the request shows it from what was kept", wantEnd: DeviceEndJoined, again: true, answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
			},
			check: confirmed},
		{name: "a rerun past 86,430 seconds finds nothing kept and ends as a request that the service dropped", wantErr: "could not be read", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(join.ConfirmLife)
			},
			check: func(t *testing.T, w *inviteWorld, j joiner, _ RequestResult) {
				if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.JoinRequestPinsDir, j.req.RequestID+".kept")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the kept request after ts plus 86,430 seconds: %v, want it swept", err)
				}
			}},
		{name: "a rerun under another LABEL after the publish shows no code", label: "laptop", wantErr: "names another device", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
			}},
		{name: "a kept request whose bytes are not the pinned ones is Stale and shows no code", wantErr: "not the one that this device answered", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
				other, _ := w.joinRequestOf(t, w.followed(t), func(r *agentdoc.JoinRequest) { r.TS-- })
				w.plantKeptRequest(t, j.req.RequestID, &ownerv1.StoredJoinRequest{Request: other.GetRequest(), Reveal: j.nonce, Identity: other.GetIdentity()})
			}},
		{name: "a rerun past 86,430 seconds of a request that the service still serves is Window", wantErr: "outside the clock window", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.clock.advance(join.ConfirmLife)
			}},
		{name: "a service that fails for the request is not answered from the kept request", wantErr: "could not be read", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.fail()
				w.clock.advance(24 * time.Hour)
			}},
		{name: "a Reject of a request that the service dropped is not answered from the kept request and cancels nothing", wantErr: "could not be read", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
			},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", rejected)
			}},
		{name: "an I didn't do this for a request that the service dropped is not answered from the kept request and blocks nothing", wantErr: "could not be read", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
			},
			last: func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
				return w.approveRequest(t, label, j, "", notMe)
			}},
		{name: "a kept request that is not the live one is Stale at the check of the kept bytes", wantErr: "not the one that this device answered", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.clock.advance(631 * time.Second)
				other, _ := w.joinRequestOf(t, w.followed(t), func(r *agentdoc.JoinRequest) { r.TS-- })
				w.plantKeptRequest(t, j.req.RequestID, &ownerv1.StoredJoinRequest{Request: other.GetRequest(), Reveal: j.nonce, Identity: other.GetIdentity()})
			}},
		{name: "a kept reveal that misses the commit is Commit at the check of the kept reveal", wantErr: "does not meet", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.publishedRun(t, j)
				w.clock.advance(631 * time.Second)
				_, _, live := w.co.joinRuns.snapshot()
				w.plantKeptRequest(t, j.req.RequestID, &ownerv1.StoredJoinRequest{Request: live.GetRequest(), Reveal: bytes.Repeat([]byte{0x45}, agentdoc.NonceSize), Identity: live.GetIdentity()})
			}},
		{name: "a rerun after a publish that never landed shows no code", wantErr: "outside the clock window", answers: 1, kept: true,
			before: func(t *testing.T, w *inviteWorld, j joiner) {
				w.answeredAndRevealed(t, j, j.nonce)
				w.co.downPublish.Store(true)
				if res, err := w.approveRequest(t, j.req.Label, j, w.shownCode(t, j), typedRequestCode); err == nil {
					t.Fatalf("the run whose publish fails returned %+v, want an error", res)
				}
				w.co.downPublish.Store(false)
				w.clock.advance(631 * time.Second)
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			head := w.followed(t)
			var edit func(*agentdoc.JoinRequest)
			if tc.edit != nil {
				edit = func(r *agentdoc.JoinRequest) { tc.edit(r, head, w.clock.Now()) }
			}
			stored, j := w.joinRequestOf(t, head, edit)
			w.co.joinRuns, w.co.joinBlocks = &joinRequestFake{stored: stored}, &joinBlockFake{}
			if tc.before != nil {
				tc.before(t, w, j)
			}
			label := tc.label
			if label == "" {
				label = j.req.Label
			}
			w.co.mu.Lock()
			published := len(w.co.requests)
			w.co.mu.Unlock()
			last := tc.last
			if last == nil {
				last = func(t *testing.T, w *inviteWorld, j joiner, label string) (RequestResult, error) {
					return w.approveRequest(t, label, j, "", nil)
				}
			}
			res, err := last(t, w, j, label)
			switch {
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("the run returned %+v, %v, want the refusal %q\n%s", res, err, tc.wantErr, w.out)
			case tc.wantErr == "" && (err != nil || res.End != tc.wantEnd):
				t.Fatalf("the run returned %+v, %v, want the end %q\n%s", res, err, tc.wantEnd, w.out)
			}
			answers, cancels, _ := w.co.joinRuns.snapshot()
			if answers != tc.answers || !slices.Equal(cancels, tc.cancels) {
				t.Errorf("the service took %d answers and the cancels %v, want %d and %v", answers, cancels, tc.answers, tc.cancels)
			}
			asked, _ := w.co.joinBlocks.snapshot()
			if tc.blocked != (len(asked) > 0) || tc.blocked && (len(asked) != 1 || asked[0].GetRequestId() != j.req.RequestID || asked[0].GetMethodId() != "") {
				t.Errorf("the service was asked to block %v, want 1 block by the request_id %s: %v", asked, j.req.RequestID, tc.blocked)
			}
			if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.JoinRequestPinsDir, j.req.RequestID)); (err == nil) != tc.kept {
				t.Errorf("the request's pin: %v, want kept %v", err, tc.kept)
			}
			w.co.mu.Lock()
			published = len(w.co.requests) - published
			w.co.mu.Unlock()
			if want := tc.wantEnd == DeviceEndJoined && !tc.again; (published > 0) != want {
				t.Errorf("the run made %d publishes, want a publish %v", published, want)
			}
			if tc.check != nil {
				tc.check(t, w, j, res)
			}
		})
	}
}

func TestTheTerminalApprovesTheOneJoinRequestForItsLabel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		typed    string
		yes      bool
		again    bool
		live     bool
		twice    bool
		blocked  bool
		wantErr  string
		cancels  []ownerv1.CancelReason
		plant    func(t *testing.T, w *inviteWorld, j joiner, second *ownerv1.StoredJoinRequest)
		againErr string
		said     string
	}{
		{name: "2 requests for the label ask nothing and answer nothing", twice: true, wantErr: errRequestsForLabel.Error()},
		{name: "a no and a no reject the request", typed: "n\nn\n", wantErr: "is cancelled", cancels: []ownerv1.CancelReason{ownerv1.CancelReason_CANCEL_REASON_OWNER}},
		{name: "a no and a yes to it was not me block the identity", typed: "n\ny\n", blocked: true},
		{name: "a yes and the code publish the device and say the confirmation code", typed: "y\n", yes: true},
		{name: "a run after the publish says the confirmation code again and asks nothing", typed: "y\n", yes: true, again: true},
		{name: "a run after the publish within the request's 600 seconds says the confirmation code again and asks nothing", typed: "y\n", yes: true, again: true, live: true},
		{name: "a kept file that does not decode is said and skipped, and the code is still shown", typed: "y\n", yes: true, again: true,
			said: "A kept join request was skipped",
			plant: func(t *testing.T, w *inviteWorld, _ joiner, _ *ownerv1.StoredJoinRequest) {
				w.plantKept(t, otherRequestID, []byte{0xff, 0xff})
			}},
		{name: "a kept request of a device that the head does not hold is skipped, and the code is still shown", typed: "y\n", yes: true, again: true,
			plant: func(t *testing.T, w *inviteWorld, j joiner, _ *ownerv1.StoredJoinRequest) {
				stranger, _ := w.joinRequestOf(t, w.followed(t), func(r *agentdoc.JoinRequest) { r.RequestID = otherRequestID })
				w.plantKeptRequest(t, otherRequestID, &ownerv1.StoredJoinRequest{Request: stranger.GetRequest(), Reveal: j.nonce, Identity: stranger.GetIdentity()})
			}},
		{name: "a live request and a different kept request of the same device are refused with no code", typed: "y\n", yes: true, again: true, live: true,
			againErr: "more than 1 request of a device that this device published has this name",
			plant: func(t *testing.T, w *inviteWorld, j joiner, second *ownerv1.StoredJoinRequest) {
				w.plantKeptRequest(t, otherRequestID, &ownerv1.StoredJoinRequest{Request: second.GetRequest(), Reveal: j.nonce, Identity: second.GetIdentity()})
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			signer, keyLine := ed25519Signer(t)
			stored, j := w.joinRequestSignedBy(t, w.followed(t), func(r *agentdoc.JoinRequest) { r.Key = keyLine }, signer)
			w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{Requests: []*ownerv1.StoredJoinRequest{proto.CloneOf(stored)}}
			if tc.twice {
				w.co.joinRequests.Requests = append(w.co.joinRequests.Requests, proto.CloneOf(stored))
			}
			w.co.joinRuns = &joinRequestFake{stored: stored, onAnswer: func(s *ownerv1.StoredJoinRequest) {
				s.Reveal, s.State = bytes.Clone(j.nonce), ownerv1.JoinRequestState_JOIN_REQUEST_STATE_REVEALED
				code, err := agentdoc.SigninCode(tenant, j.req.RequestID, j.key, j.nonce, s.GetAnswer(), j.req.Head)
				if err != nil {
					t.Error(err)
				}
				w.in.type_(join.FormatCode(code) + "\n")
			}}
			w.co.joinBlocks = &joinBlockFake{}
			w.in.type_(tc.typed)
			err := w.publisher().ApproveDeviceInTerminal(t.Context(), j.req.Label, time.Second)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("the terminal run returned %v, want the error %q\n%s", err, tc.wantErr, w.out)
			}
			if _, cancels, _ := w.co.joinRuns.snapshot(); !slices.Equal(cancels, tc.cancels) {
				t.Errorf("the service took the cancels %v, want %v", cancels, tc.cancels)
			}
			if asked, _ := w.co.joinBlocks.snapshot(); tc.blocked != (len(asked) == 1 && asked[0].GetRequestId() == j.req.RequestID) {
				t.Errorf("the service was asked to block %v, want 1 block by the request_id: %v", asked, tc.blocked)
			}
			if said := strings.Contains(w.out.String(), "is blocked from your account"); said != tc.blocked {
				t.Errorf("the terminal said that the sign-in is blocked: %v, want %v\n%s", said, tc.blocked, w.out)
			}
			if said := strings.Contains(w.out.String(), "Type this confirmation code on the new device"); said != tc.yes {
				t.Errorf("the terminal said the confirmation code: %v, want %v\n%s", said, tc.yes, w.out)
			}
			if !tc.again {
				return
			}
			w.out.Reset()
			if !tc.live {
				w.co.joinRequests = &ownerv1.ListJoinRequestsResponse{}
				w.co.joinRuns.drop()
				w.clock.advance(24 * time.Hour)
			}
			if tc.plant != nil {
				second, _ := w.joinRequestSignedBy(t, w.followed(t), func(r *agentdoc.JoinRequest) {
					*r = j.req
					r.RequestID, r.TS = otherRequestID, r.TS-1
				}, signer)
				tc.plant(t, w, j, second)
			}
			err = w.publisher().ApproveDeviceInTerminal(t.Context(), j.req.Label, time.Second)
			if (err == nil) != (tc.againErr == "") || (err != nil && !strings.Contains(err.Error(), tc.againErr)) {
				t.Fatalf("the terminal run after the publish returned %v, want the error %q\n%s", err, tc.againErr, w.out)
			}
			want := "Type this confirmation code on the new device: " + join.FormatCode(w.confirmCodeOf(t, j))
			if said := strings.Contains(w.out.String(), want); said != (tc.againErr == "") || strings.Contains(w.out.String(), "Is this your new device") {
				t.Errorf("the terminal run after the publish said %q, want the code %v and no question", w.out, tc.againErr == "")
			}
			if !strings.Contains(w.out.String(), tc.said) {
				t.Errorf("the terminal run after the publish said %q, want it to say %q", w.out, tc.said)
			}
		})
	}
}
