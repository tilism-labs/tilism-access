package publish

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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

func TestTheRoleSwapSendsAProofOnlyForThisDevicesOwnCode(t *testing.T) {
	secret := [agentdoc.SwapSecretSize]byte(bytes.Repeat([]byte{0x5c}, agentdoc.SwapSecretSize))
	own := strings.ReplaceAll(laptopCode(t), "-", "")
	swapPayload := func(inviteID, code string) string {
		p, err := agentdoc.Payload(agentdoc.FlowDeviceInvite, inviteID, "laptop", agentdoc.KindCode, code, &secret)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	other := "ABCDEFGH"
	if other == own {
		t.Fatal("the other code is laptop's own, so the row of a code that differs proves nothing")
	}
	tests := []struct {
		name, scan, found, reason string
		proofs                    int
	}{
		{"laptop's payload of this device's own code", swapPayload(joinInviteID, own), scanProofSent, "", 1},
		{"a payload whose code is another run's", swapPayload(joinInviteID, other), scanDiffers, "", 0},
		{"a payload of another invite", swapPayload(strings.Repeat("4e", 16), own), scanPayloadRefused, DevicePayloadOtherRun, 0},
		{"a confirmation's 7 fields, which an invite never has", "tlmaccess-pair:1:device-invite:" + joinInviteID + ":laptop:confirm:" + own, scanPayloadRefused, DevicePayloadNotACode, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
			if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the first run = %v, want laptop's code at exit 3", err)
			}
			var stderr bytes.Buffer
			w.publisher.Admin.Err = &stderr
			w.publisher.Admin.In = strings.NewReader(tc.scan)
			w.in.DeviceJoin.ScanStdin = true
			err := w.run(t, nil)
			if !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the run with the scan = %v, want the code's document at exit 3", err)
			}
			doc := w.doc(t)
			if doc.ScanResult == nil || *doc.ScanResult != tc.found || (doc.PayloadReason == nil) != (tc.reason == "") ||
				(tc.reason != "" && *doc.PayloadReason != tc.reason) || doc.Code == nil || strings.Contains(w.out.String(), `"confirm`) {
				t.Errorf("the run printed %s, want laptop's code with scan_result %q and payload_reason %q, and no confirmation", w.out.String(), tc.found, tc.reason)
			}
			w.agent.mu.Lock()
			proofs := slices.Clone(w.agent.proofs)
			w.agent.mu.Unlock()
			if len(proofs) != tc.proofs {
				t.Fatalf("the service got %d proofs, want %d", len(proofs), tc.proofs)
			}
			if tc.proofs == 1 {
				ok, err := agentdoc.VerifySwapProof(proofs[0], secret, agentdoc.FlowDeviceInvite, exampleTenant, joinInviteID, "laptop", signertest.PublicKey(), revealOf("laptop", sealedNonce["laptop"]).GetReveal(), nil, joinAnchorHash)
				if err != nil || !ok {
					t.Errorf("laptop's check of the proof = %v, %v, want true", ok, err)
				}
			}
			assertSecretAbsent(t, hex.EncodeToString(secret[:]), w.out.String(), stderr.String(), err.Error(), w.paths.Owner)
		})
	}
}

func TestAProofForACancelledInviteEndsTheJoinCancelled(t *testing.T) {
	secret := [agentdoc.SwapSecretSize]byte(bytes.Repeat([]byte{0x5c}, agentdoc.SwapSecretSize))
	scan, err := agentdoc.Payload(agentdoc.FlowDeviceInvite, joinInviteID, "laptop", agentdoc.KindCode, strings.ReplaceAll(laptopCode(t), "-", ""), &secret)
	if err != nil {
		t.Fatal(err)
	}
	w := newJoinWorld(t, false)
	w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the first run = %v, want laptop's code at exit 3", err)
	}
	w.agent.script(func(a *deviceAgent) { a.cancelAtProof = true })
	w.publisher.Admin.In = strings.NewReader(scan)
	w.in.DeviceJoin.ScanStdin = true
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run with the scan = %v, want the end `cancelled` at exit 3", err)
	}
	if rec, _ := w.record(t); rec.End != endCancelled {
		t.Errorf("the record's end = %q, want %q", rec.End, endCancelled)
	}
}

func assertSecretAbsent(t *testing.T, marker, stdout, stderr, runErr, dir string) {
	t.Helper()
	for name, text := range map[string]string{"stdout": stdout, "stderr": stderr, "the run's error": runErr} {
		if strings.Contains(text, marker) {
			t.Errorf("%s holds the role swap's secret", name)
		}
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: a file of the state directory that this test made
		if err == nil && bytes.Contains(b, []byte(marker)) {
			t.Errorf("%s holds the role swap's secret", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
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
