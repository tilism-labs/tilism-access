package publish

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type revealedRun struct {
	file   string
	d      joiningDevice
	device string
	nonce  []byte
}

func (w *inviteWorld) revealed(t *testing.T) revealedRun {
	t.Helper()
	_, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, "")
	if res, err := w.addDevice(t, joinedArgs(file)); err != nil || res.Waiting != DeviceWaitCode {
		t.Fatalf("the run returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
	}
	w.inv.mu.Lock()
	reveal := w.inv.reveals[0]
	w.inv.mu.Unlock()
	return revealedRun{file: file, d: d, device: reveal.GetDevice(), nonce: reveal.GetReveal()}
}

func (r revealedRun) code(t *testing.T) string {
	t.Helper()
	code, err := agentdoc.DeviceInviteCode(tenant, r.d.id, r.device, r.d.key, r.nonce, r.d.head)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (r revealedRun) scanOf(t *testing.T, code string) string {
	t.Helper()
	payload, err := agentdoc.Payload(agentdoc.FlowDeviceInvite, r.d.id, r.device, agentdoc.KindCode, code, nil)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (w *inviteWorld) proves(t *testing.T, r revealedRun, payload string, other *[agentdoc.SwapSecretSize]byte) {
	t.Helper()
	want := agentdoc.PayloadWant{Flow: agentdoc.FlowDeviceInvite, RunID: r.d.id, Device: r.device, Kind: agentdoc.KindCode, Swap: true}
	code, secret, err := agentdoc.ReadPayload([]byte(payload), want)
	if err != nil || code != r.code(t) || secret == nil {
		t.Fatalf("the new device reads the approver's payload as %q, %v, want its own code and a secret", code, err)
	}
	if other != nil {
		secret = other
	}
	proof, err := agentdoc.SwapProof(*secret, agentdoc.FlowDeviceInvite, tenant, r.d.id, r.device, r.d.key, r.nonce, nil, r.d.head)
	if err != nil {
		t.Fatal(err)
	}
	w.inv.edit(t, r.d.id, func(s *ownerv1.StoredInvite) { s.Proof = proof[:] })
}

func (w *inviteWorld) act(t *testing.T, r revealedRun, in string, set func(*DeviceArgs)) (DeviceResult, error) {
	t.Helper()
	args := joinedArgs(r.file)
	if set != nil {
		set(&args)
	}
	w.in.type_(in)
	return w.addDevice(t, args)
}

func typedCode(a *DeviceArgs) { a.CodeStdin = true }
func scanned(a *DeviceArgs)   { a.ScanStdin = true }
func compared(a *DeviceArgs)  { a.Compare = true }
func swapped(a *DeviceArgs)   { a.Swap = true }
func approved(a *DeviceArgs)  { a.Approve = true }

func TestEveryWayOfTheCodeIsTakenByTheRulesOfEveryFlow(t *testing.T) {
	t.Parallel()
	wrong := "AAAA-AAAA\n"
	tests := []struct {
		name   string
		before func(t *testing.T, w *inviteWorld, r revealedRun)
		last   func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error)
		check  func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error)
	}{
		{
			name: "2 typed codes and 1 scanned code that differ are 1 count of 3",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) {
				for range 2 {
					if res, err := w.act(t, r, wrong, typedCode); err != nil || res.CodeResult != DeviceCodeDiffers {
						t.Fatalf("a typed code that differs returned %+v, %v", res, err)
					}
				}
			},
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, r.scanOf(t, "AAAAAAAA"), scanned)
			},
			check: func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
				mismatch := ownerv1.CancelReason_CANCEL_REASON_MISMATCH
				if _, _, cancels := w.inv.snapshot(); err != nil || res.End != DeviceEndMismatch || !slices.Equal(cancels, []cancelled{{r.d.id, mismatch}}) {
					t.Errorf("the scan returned %+v, %v with the cancels %v, want the end %q and 1 cancel MISMATCH", res, err, cancels, DeviceEndMismatch)
				}
			},
		},
		{
			name: "a scanned code that differs says to stop reading",
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, r.scanOf(t, "AAAAAAAA"), scanned)
			},
			check: func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
				if err != nil || res.CodeResult != DeviceCodeStopReading || res.TriesLeft != 2 || w.misses(t, r.d.id) != 1 {
					t.Errorf("the scan returned %+v, %v, want %q with 2 tries left", res, err, DeviceCodeStopReading)
				}
			},
		},
		{
			name: "a scan followed by a line ending is no payload and counts nothing",
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, r.scanOf(t, r.code(t))+"\n", scanned)
			},
			check: func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
				if err != nil || res.CodeResult != DeviceCodePayloadRefused || res.PayloadReason != DevicePayloadNotACode || w.misses(t, r.d.id) != 0 {
					t.Errorf("the scan returned %+v, %v after %d misses, want %q (%q) and none", res, err, w.misses(t, r.d.id), DeviceCodePayloadRefused, DevicePayloadNotACode)
				}
			},
		},
		{
			name:   "the text that compare and confirm showed closes typing",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) { w.takes(t, r, compared, DeviceWaitCode) },
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, r.code(t)+"\n", typedCode)
			},
			check: refusedAsClosed,
		},
		{
			name:   "a shown role swap closes compare and confirm",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) { w.takes(t, r, swapped, DeviceWaitProof) },
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, "", compared)
			},
			check: refusedAsClosed,
		},
		{
			name:   "a shown role swap closes typing",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) { w.takes(t, r, swapped, DeviceWaitProof) },
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, r.code(t)+"\n", typedCode)
			},
			check: refusedAsClosed,
		},
		{
			name: "an Approve with no code shown crossed nothing",
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, "", approved)
			},
			check: refusedAsClosed,
		},
		{
			name:   "an Approve before the proof waits for it",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) { w.takes(t, r, swapped, DeviceWaitProof) },
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) {
				return w.act(t, r, "", approved)
			},
			check: func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
				if err != nil || res.Waiting != DeviceWaitProof || res.ProofResult != DeviceProofWaiting || res.End != "" {
					t.Errorf("the Approve returned %+v, %v, want the wait for the proof", res, err)
				}
			},
		},
		{
			name: "a proof under another secret ends the run at once",
			before: func(t *testing.T, w *inviteWorld, r revealedRun) {
				res := w.takes(t, r, swapped, DeviceWaitProof)
				var other [agentdoc.SwapSecretSize]byte
				if _, err := rand.Read(other[:]); err != nil {
					t.Fatal(err)
				}
				w.proves(t, r, res.Payload, &other)
			},
			last: func(t *testing.T, w *inviteWorld, r revealedRun) (DeviceResult, error) { return w.act(t, r, "", nil) },
			check: func(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
				mismatch := ownerv1.CancelReason_CANCEL_REASON_MISMATCH
				_, _, cancels := w.inv.snapshot()
				if err != nil || res.End != DeviceEndMismatch || res.ProofResult != DeviceProofDiffers || !slices.Equal(cancels, []cancelled{{r.d.id, mismatch}}) {
					t.Errorf("the run returned %+v, %v with the cancels %v, want the end %q with the proof differs and 1 cancel MISMATCH", res, err, cancels, DeviceEndMismatch)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			r := w.revealed(t)
			if tc.before != nil {
				tc.before(t, w, r)
			}
			res, err := tc.last(t, w, r)
			tc.check(t, w, r, res, err)
			if got := adminLine(w.headDoc(t), newDevice); got != "" {
				t.Errorf("the head holds the new device's key after %s", tc.name)
			}
		})
	}
}

func (w *inviteWorld) takes(t *testing.T, r revealedRun, set func(*DeviceArgs), waiting string) DeviceResult {
	t.Helper()
	res, err := w.act(t, r, "", set)
	if err != nil || res.Waiting != waiting {
		t.Fatalf("the run returned %+v, %v, want the wait for %q\n%s", res, err, waiting, w.out)
	}
	return res
}

func refusedAsClosed(t *testing.T, w *inviteWorld, r revealedRun, res DeviceResult, err error) {
	t.Helper()
	if !errors.Is(err, join.ErrWayClosed) || w.misses(t, r.d.id) != 0 {
		t.Errorf("the run returned %+v, %v after %d misses, want %v and none", res, err, w.misses(t, r.d.id), join.ErrWayClosed)
	}
}

func TestTheRoleSwapAndCompareAndConfirmEachAddTheDevice(t *testing.T) {
	t.Parallel()
	for _, way := range []string{DeviceWayCompare, DeviceWaySwap} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, sealedWorld(t))
			r := w.revealed(t)
			var markers []string
			if way == DeviceWayCompare {
				res := w.takes(t, r, compared, DeviceWaitCode)
				if res.Code != join.FormatCode(r.code(t)) || !slices.Equal(res.Ways(), []string{DeviceWayCompare}) {
					t.Fatalf("--compare returned %+v, want the code's text and the compare way alone", res)
				}
			} else {
				first := w.takes(t, r, swapped, DeviceWaitProof)
				again := w.takes(t, r, nil, DeviceWaitProof)
				if first.Payload == "" || again.Payload != first.Payload {
					t.Fatalf("the rerun after --swap shows the payload %q, want the first run's", again.Payload)
				}
				w.proves(t, r, first.Payload, nil)
				if res := w.takes(t, r, nil, DeviceWaitCode); res.ProofResult != DeviceProofMatched {
					t.Fatalf("the run after the proof returned %+v, want the proof matched", res)
				}
				markers = append(markers, first.Payload[strings.LastIndex(first.Payload, ":")+1:])
			}
			markers = append(markers, r.code(t), join.FormatCode(r.code(t)))
			res, err := w.act(t, r, "", approved)
			if err != nil || res.End != DeviceEndJoined {
				t.Fatalf("--approve returned %+v, %v, want the end %q\n%s", res, err, DeviceEndJoined, w.out)
			}
			for _, m := range markers {
				if bytes.Contains(w.out.Bytes(), []byte(m)) {
					t.Errorf("the run's output holds %q, which is the code or the secret", m)
				}
			}
		})
	}
}

func TestTheWaysNeverOfferCompareAndConfirmFirst(t *testing.T) {
	t.Parallel()
	open := DeviceResult{Waiting: DeviceWaitCode}.Ways()
	if c := slices.Index(open, DeviceWayCompare); c < 0 || slices.Index(open, DeviceWayScan) > c || slices.Index(open, DeviceWaySwap) > c {
		t.Errorf("the ways are %v, want the scan and the role swap before compare", open)
	}
	if got := (DeviceResult{End: DeviceEndJoined}).Ways(); got != nil {
		t.Errorf("an end lists the ways %v, want none", got)
	}
}
