package publish

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

var sealedNonce = map[string]byte{"laptop": 0x11, "phone": 0x22}

func revealOf(device string, b byte) *ownerv1.InviteReveal {
	return &ownerv1.InviteReveal{Device: device, Reveal: bytes.Repeat([]byte{b}, agentdoc.NonceSize)}
}

func laptopCode(t *testing.T) string {
	t.Helper()
	code, err := agentdoc.DeviceInviteCode(exampleTenant, joinInviteID, "laptop", signertest.PublicKey(), revealOf("laptop", sealedNonce["laptop"]).GetReveal(), joinAnchorHash)
	if err != nil {
		t.Fatal(err)
	}
	return join.FormatCode(code)
}

func TestAFirstRevealThatMissesItsCommitEndsAtRevealRefused(t *testing.T) {
	tests := []struct {
		name    string
		reveals []*ownerv1.InviteReveal
	}{
		{"a device that the invite holds no commitment for", []*ownerv1.InviteReveal{revealOf("tablet", sealedNonce["laptop"])}},
		{"a nonce that misses, before a reveal that meets its commitment", []*ownerv1.InviteReveal{revealOf("laptop", 0x33), revealOf("phone", sealedNonce["phone"])}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			w.agent.script(func(a *deviceAgent) { a.reveals = tc.reveals })
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the join = %v, want its end at exit 3", err)
			}
			if doc := w.doc(t); doc.End == nil || *doc.End != endRevealRefused || doc.Code != nil || doc.Approver != nil {
				t.Errorf("the run printed %s, want the end %s with no code and no approver", w.out.String(), endRevealRefused)
			}
			if rec, _ := w.record(t); rec.Approver != "" || rec.Nonce != nil {
				t.Errorf("the record holds the reveal of %q, want none", rec.Approver)
			}
		})
	}
}

func TestARerunShowsTheCodeOfTheRecordedRevealOnly(t *testing.T) {
	w := newJoinWorld(t, false)
	w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
	if err := w.run(t, stopAt("reveal")); !errors.Is(err, errStopped) || w.stopID(t) != stopOther || w.doc(t).Code != nil {
		t.Fatalf("the run stopped after its reveal = %v and printed %q, want the stop %s and no code", err, w.out.String(), stopOther)
	}
	w.agent.script(func(a *deviceAgent) {
		a.reveals = []*ownerv1.InviteReveal{revealOf("phone", sealedNonce["phone"]), revealOf("laptop", sealedNonce["laptop"])}
	})
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want it to wait at exit 3", err)
	}
	doc := w.doc(t)
	if doc.Approver == nil || *doc.Approver != "laptop" || doc.Code == nil || *doc.Code != laptopCode(t) || !slices.Equal(doc.WaitingFor, []string{waitCode}) {
		t.Errorf("the rerun printed %s, want laptop's code, which the first run took", w.out.String())
	}
}

func TestARunEndsAtWaitSWithTheDocumentOfWhatItWaitsFor(t *testing.T) {
	w := newJoinWorld(t, false)
	w.in.DeviceJoin.WaitS = 1
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the join = %v, want it to wait at exit 3", err)
	}
	if doc := w.doc(t); !slices.Equal(doc.WaitingFor, []string{waitReveal}) || doc.End != nil || w.paused != time.Second {
		t.Errorf("the run waited %v and printed %s, want 1s and the wait for a reveal", w.paused, w.out.String())
	}
}

func TestTheCodeReachesNoLogLine(t *testing.T) {
	w := newJoinWorld(t, false)
	w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
	var stderr bytes.Buffer
	w.publisher.Admin.Err = &stderr
	err := w.run(t, nil)
	if !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the join = %v, want it to wait at exit 3", err)
	}
	code := laptopCode(t)
	if doc := w.doc(t); doc.Code == nil || *doc.Code != code {
		t.Fatalf("the run printed %s, want laptop's code", w.out.String())
	}
	for _, form := range []string{code, strings.ReplaceAll(code, "-", "")} {
		if strings.Contains(stderr.String(), form) || (err != nil && strings.Contains(err.Error(), form)) {
			t.Errorf("stderr or the run's error holds the code, want stdout alone")
		}
	}
}
