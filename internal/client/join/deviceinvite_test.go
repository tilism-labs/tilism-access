package join

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const deviceLabel = "desktop"

var deviceNonce = bytes.Repeat([]byte{0x44}, agentdoc.NonceSize)

func newDevicePending(t testing.TB, h policydoc.Parsed, seed byte) *Pending {
	t.Helper()
	p, err := NewDeviceInvite(randomOf(seed), frozen, tenantID, deviceLabel, h)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type newDevice struct {
	admin   ssh.Signer
	readKey string
	sealKey string
}

func newDeviceOf(t testing.TB) newDevice {
	t.Helper()
	seal, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return newDevice{
		admin: edSigner(t, 6), readKey: keyLine(readSigner(t, 7).PublicKey()), sealKey: base64.StdEncoding.EncodeToString(seal.PublicKey().Bytes()),
	}
}

func (d newDevice) joinEntry(t testing.TB, invite ssh.Signer, id string) *commonv1.Entry {
	t.Helper()
	doc, err := canon.Encode(agentdoc.DeviceJoin{
		InviteID: id, Key: keyLine(d.admin.PublicKey()), Kind: "software", ReadKey: d.readKey, SealKey: d.sealKey, Tenant: tenantID, TS: frozenTS + 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	return signedJoin(t, doc, invite, d.admin)
}

func signedJoin(t testing.TB, doc []byte, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	entry := &commonv1.Entry{Object: doc}
	for _, s := range signers {
		sig, err := sshsig.Sign(s, agentdoc.NamespaceDeviceJoin, doc)
		if err != nil {
			t.Fatal(err)
		}
		entry.Sigs = append(entry.Sigs, sig)
	}
	return entry
}

type deviceRun struct {
	p      *Pending
	stored *ownerv1.StoredInvite
	device newDevice
	head   policydoc.Doc
}

func newDeviceRun(t testing.TB, h policydoc.Parsed) deviceRun {
	t.Helper()
	p, d := newDevicePending(t, h, 1), newDeviceOf(t)
	return deviceRun{p: p, stored: storedInvite(t, p, macReadKey(t), d.joinEntry(t, edSigner(t, 1), p.inviteID)), device: d, head: h.Doc()}
}

func (r deviceRun) verify(t testing.TB, v sigdoc.Verifier, w Want) (*Joined, error) {
	t.Helper()
	return w.Verify(t.Context(), v, r.head, r.stored, frozen.Add(time.Minute))
}

type failVerifier struct{ t *testing.T }

func (f failVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	f.t.Error("the verifier was called, so a Want that names no 1 flow was read")
	return sshsig.Verified{}, errors.New("called")
}

func TestVerifyRefusesAWantWithBothOrNeitherName(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	run := newDeviceRun(t, headOf(t, v, admin, tenantID))
	for _, row := range []struct {
		name string
		edit func(*Want)
	}{
		{"an agent and a label", func(w *Want) { w.Agent = agentName }},
		{"no agent and no label", func(w *Want) { w.Label = "" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := run.p.Want()
			row.edit(&w)
			joined, err := w.Verify(t.Context(), failVerifier{t}, run.head, run.stored, frozen)
			if !errors.Is(err, errWantNames) || joined != nil {
				t.Errorf("got a join %v and the error %v, want no join and %v", joined != nil, err, errWantNames)
			}
		})
	}
}

func TestVerifyRefusesTheOtherFlowsInvite(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	// Both invites carry the same name, so that only the flow tells the Want from the invite.
	agentRun, err := NewInvite(randomOf(1), frozen, tenantID, deviceLabel, h)
	if err != nil {
		t.Fatal(err)
	}
	device := newDeviceRun(t, h)
	agentByReadKey := storedInvite(t, agentRun, macReadKey(t), joinEntry(t, mustToken(t, agentRun), edSigner(t, 9)))
	deviceByAdmin := storedInvite(t, device.p, admin, device.stored.GetJoin())
	for _, row := range []struct {
		name   string
		stored *ownerv1.StoredInvite
		want   Want
	}{
		{"an agent invite for a Want with a label", agentByReadKey, Want{Tenant: tenantID, InviteID: agentRun.inviteID, Label: deviceLabel}},
		{"a device invite for a Want with an agent", deviceByAdmin, Want{Tenant: tenantID, InviteID: device.p.inviteID, Agent: deviceLabel}},
	} {
		t.Run(row.name, func(t *testing.T) {
			joined, err := row.want.Verify(t.Context(), v, device.head, row.stored, frozen.Add(time.Minute))
			if !errors.Is(err, sshsig.ErrNamespace) || joined != nil {
				t.Errorf("got a join %v and the error %v, want no join and %v", joined != nil, err, sshsig.ErrNamespace)
			}
		})
	}
}

func mustToken(t testing.TB, p *Pending) Token {
	t.Helper()
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAnInviteVerifiesOnlyUnderTheKeysOfItsFlow(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	phoneRead := readSigner(t, 0x54)
	h := headWith(t, v, admin, tenantID, readKeyOf(t, macReadKey(t), "mac"), readKeyOf(t, phoneRead, "phone"))
	device, agent := newDevicePending(t, h, 1), newPending(t, h, 1)
	for _, row := range []struct {
		name   string
		p      *Pending
		signer ssh.Signer
		want   error
		by     string
	}{
		{"a device invite by the 1st read key of the head", device, macReadKey(t), nil, "mac"},
		{"a device invite by the 2nd read key of the head", device, phoneRead, nil, "phone"},
		{"a device invite by an admin key of the head", device, admin, sshsig.ErrUntrustedKey, ""},
		{"a device invite by a read key outside the head", device, readSigner(t, 0x53), sshsig.ErrUntrustedKey, ""},
		{"an agent invite by a read key of the head", agent, macReadKey(t), sshsig.ErrUntrustedKey, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, by, err := row.p.Want().VerifyInvite(t.Context(), v, h.Doc(), storedInvite(t, row.p, row.signer, nil))
			if !errors.Is(err, row.want) || by != row.by {
				t.Errorf("got the inviting device %q and %v, want %q and %v", by, err, row.by, row.want)
			}
		})
	}
}

func readKeyOf(t testing.TB, signer ssh.Signer, device string) policydoc.ReadKey {
	t.Helper()
	seal, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.ReadKey{Key: keyLine(signer.PublicKey()), Device: device, SealKey: base64.StdEncoding.EncodeToString(seal.PublicKey().Bytes())}
}

func TestVerifyRefusesADeviceInviteOfAnotherLabelOrID(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	run := newDeviceRun(t, headOf(t, v, admin, tenantID))
	for _, row := range []struct {
		name string
		edit func(*Want)
	}{
		{"a label that differs", func(w *Want) { w.Label = "laptop" }},
		{"an invite_id that differs", func(w *Want) { w.InviteID = strings.Repeat("2f", 16) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := run.p.Want()
			w.Doc = nil
			row.edit(&w)
			joined, err := run.verify(t, v, w)
			if !errors.Is(err, ErrNotThisInvite) || joined != nil {
				t.Errorf("got a join %v and the error %v, want no join and %v", joined != nil, err, ErrNotThisInvite)
			}
		})
	}
}

const (
	workedDeviceInvite = `{"commits":[{"commit":"90c2adfbeb95823a181c56cca853c088855458265b7d5ca5383e270322cef338","device":"laptop"},{"commit":"827207d7c0e1e9752c9212141dabbe8f38cc2f7359f03f1223df4689392254ae","device":"phone"}],"expires":1700000900,"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","invite_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c","label":"desktop","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000000}`
	workedDeviceJoin   = `{"invite_id":"3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqHX/8es4RRV3rNWv7kBUVlaN18ieCQhjoFV7x69J8X","kind":"software","read_key":"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLAb/Eotf+IJXmYnzFyvmr0VPVtVH+f22mFdqdG/0QHo0ZHoWQLAo06qOhbmZogLcwWfZYxNam5XwJWd6AEJsPprVr1j0dVwGpPRUyLyJnoVUmZBxgzQfJEqbfWKqZPYmw==","seal_key":"BDrasV1mJWvxXNcWA1s/BBRE5RL+0d1k1Lp1WX0g42bxVG0skKg+uroBWVCZ5fP/u9M4THSU3mdZ/dXmXvrpzGc=","tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","ts":1700000100}`
	workedHead         = "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658"
	otherHead          = "sha256:2f69e1c0473f581e3384a5fa3215f054c087816ec244cd93287be46a7c7e958e"
)

func workedDeviceJoined(t *testing.T) *Joined {
	t.Helper()
	v := newVerifier(t)
	laptopRead := readSigner(t, 3)
	sig, err := sshsig.Sign(laptopRead, agentdoc.NamespaceDeviceInvite, []byte(workedDeviceInvite))
	if err != nil {
		t.Fatal(err)
	}
	head := policydoc.Doc{ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: keyLine(laptopRead.PublicKey()), Device: "laptop"})}
	stored := &ownerv1.StoredInvite{
		Invite: &commonv1.Signed{Payload: []byte(workedDeviceInvite), Sig: sig},
		Join:   signedJoin(t, []byte(workedDeviceJoin), edSigner(t, 1), edSigner(t, 6)),
		Seal:   []byte("a seal, which Verify needs only to be served"),
	}
	want := Want{Tenant: tenantID, InviteID: strings.Repeat("3f", 16), Label: deviceLabel}
	joined, err := want.Verify(t.Context(), v, head, stored, frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return joined
}

func TestExpectDeviceDiffersAtAnotherHead(t *testing.T) {
	joined := workedDeviceJoined(t)
	nonce := bytes.Repeat([]byte{0x11}, agentdoc.NonceSize)
	heads := []struct{ head, code string }{{workedHead, "4143E0PF"}, {otherHead, "1F2BVJ6B"}}
	for i, row := range heads {
		for j, typed := range heads {
			t.Run(row.head[7:15]+" takes "+typed.code, func(t *testing.T) {
				expected, err := joined.ExpectDevice("laptop", nonce, row.head, openPins(t, t.TempDir(), frozen))
				if err != nil {
					t.Fatal(err)
				}
				_, err = expected.Match([]byte(typed.code), frozen.Add(time.Minute))
				if (i == j) != (err == nil) || (i != j && !errors.Is(err, ErrMismatch)) {
					t.Errorf("a head that gives %s took %s with %v", row.code, typed.code, err)
				}
			})
		}
	}
}

func TestADeviceMatchCarriesTheVerifiedJoinsKeys(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	run := newDeviceRun(t, h)
	tok, err := run.p.DeviceToken(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	if got := tok.Label(); got != deviceLabel {
		t.Errorf("the device token names %q, want the invite's label %q", got, deviceLabel)
	}
	if version, hash := tok.Anchor(); version != headVersion || hash != h.Hash() {
		t.Errorf("the device token anchors %d %s, want the head's version and hash", version, hash)
	}
	joined, err := run.verify(t, v, run.p.Want())
	if err != nil {
		t.Fatal(err)
	}
	expected, err := joined.ExpectDevice("mac", deviceNonce, h.Hash(), openPins(t, t.TempDir(), frozen))
	if err != nil {
		t.Fatal(err)
	}
	code, err := agentdoc.DeviceInviteCode(tenantID, run.p.inviteID, "mac", run.device.admin.PublicKey(), deviceNonce, h.Hash())
	if err != nil {
		t.Fatal(err)
	}
	m, err := expected.Match([]byte(code), frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if m.Flow() != agentdoc.FlowDeviceInvite || m.Label() != deviceLabel || m.Agent() != "" || m.InviteID() != run.p.inviteID {
		t.Errorf("the match is of the flow %q, label %q and agent %q for invite %s", m.Flow(), m.Label(), m.Agent(), m.InviteID())
	}
	if m.Key() == nil || !bytes.Equal(m.Key().Marshal(), run.device.admin.PublicKey().Marshal()) {
		t.Errorf("the match's key is %v, want the join's admin key", m.Key())
	}
	if m.Kind() != "software" || m.ReadKey() != run.device.readKey || m.SealKey() != run.device.sealKey {
		t.Errorf("the match's kind, read key and seal key are %q, %q and %q, want the join's", m.Kind(), m.ReadKey(), m.SealKey())
	}
}

func TestATokenOfTheOtherKindIsRefused(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	agent, device := newPending(t, h, 1), newDevicePending(t, h, 1)
	for _, row := range []struct {
		name string
		ask  func() error
	}{
		{"a join token of a device invite", func() error { _, err := device.Token(testAccount); return err }},
		{"a device token of an agent invite", func() error { _, err := agent.DeviceToken(testAccount); return err }},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.ask(); !errors.Is(err, errTokenKind) {
				t.Errorf("got %v, want %v", err, errTokenKind)
			}
		})
	}
}

// Each flow's code is computed over its own join only, so that an agent's code can't be shown for a device's join or the
// reverse.
func TestExpectRefusesTheOtherFlowsJoin(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	device := newDeviceRun(t, h)
	deviceJoined, err := device.verify(t, v, device.p.Want())
	if err != nil {
		t.Fatal(err)
	}
	agent := newPending(t, h, 1)
	agentStored := storedInvite(t, agent, admin, joinEntry(t, mustToken(t, agent), edSigner(t, 9)))
	agentJoined, err := agent.Want().Verify(t.Context(), v, device.head, agentStored, frozen.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		expect func() (*Expected, error)
		want   error
	}{
		{"Expect on a device join", func() (*Expected, error) { return deviceJoined.Expect("mac", deviceNonce) }, errNotThisFlow},
		{"ExpectDevice on an agent join", func() (*Expected, error) {
			return agentJoined.ExpectDevice("mac", deviceNonce, h.Hash(), openPins(t, t.TempDir(), frozen))
		}, errNotThisFlow},
		{"ExpectDevice with no pin store", func() (*Expected, error) {
			return deviceJoined.ExpectDevice("mac", deviceNonce, h.Hash(), nil)
		}, errNoPins},
	} {
		t.Run(row.name, func(t *testing.T) {
			if e, err := row.expect(); !errors.Is(err, row.want) || e != nil {
				t.Errorf("got %v and %v, want %v", e, err, row.want)
			}
		})
	}
}

func TestAWayMarkInNoSpellingOfARunIsRefusedByEveryWay(t *testing.T) {
	secret := strings.Repeat("ab", agentdoc.SwapSecretSize)
	for _, row := range []struct{ name, mark string }{
		{"text with no line end", "text"},
		{"a swap with upper-case hex", "swap " + strings.ToUpper(secret) + "\n"},
		{"a swap of 1 byte short", "swap " + secret[2:] + "\n"},
		{"a swap with no line end", "swap " + secret},
		{"a word that no run writes", "compare\n"},
	} {
		t.Run(row.name, func(t *testing.T) {
			joined := workedDeviceJoined(t)
			pins := pinned(t, t.TempDir(), joined.inviteID, pinEnd)
			if err := os.WriteFile(filepath.Join(pins.dir, wayName(joined.inviteID)), []byte(row.mark), 0o600); err != nil {
				t.Fatal(err)
			}
			e, err := joined.ExpectDevice("laptop", deviceNonce, workedHead, pins)
			if err != nil {
				t.Fatal(err)
			}
			way, err := pins.Way(joined.inviteID)
			refused(t, "Way", err)
			if way != WayNone {
				t.Errorf("Way = %v, want WayNone", way)
			}
			_, err = e.ShowText()
			refused(t, "ShowText", err)
			_, err = e.ShowSwap(rand.Reader)
			refused(t, "ShowSwap", err)
			_, err = e.MatchProof(make([]byte, 32), frozen.Add(time.Minute))
			refused(t, "MatchProof", err)
		})
	}
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, ErrWayClosed) {
		t.Errorf("%s = %v, want the refusal of a mark that no run wrote", what, err)
	}
}

func TestADeviceInviteEndsAtItsExpiresInVerifyAndMatch(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)
	run := newDeviceRun(t, h)
	for _, row := range []struct {
		name string
		do   func() error
	}{
		{"Verify at expires", func() error {
			_, err := run.p.Want().Verify(t.Context(), v, run.head, run.stored, run.p.Expires())
			return err
		}},
		{"Match at expires", func() error {
			joined, err := run.verify(t, v, run.p.Want())
			if err != nil {
				return err
			}
			expected, err := joined.ExpectDevice("mac", deviceNonce, h.Hash(), openPins(t, t.TempDir(), frozen))
			if err != nil {
				return err
			}
			_, err = expected.Match([]byte("00000000"), run.p.Expires())
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.do(); !errors.Is(err, ErrExpired) {
				t.Errorf("got %v, want %v", err, ErrExpired)
			}
		})
	}
}
