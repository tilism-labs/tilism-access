package publish

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const deviceLabel = "tablet"

type deviceInvite struct {
	id      string
	doc     []byte
	expires time.Time
	stored  *ownerv1.StoredInvite
	key     ssh.PublicKey
}

func (w *inviteWorld) holdDeviceInvite(t *testing.T, head policydoc.Parsed, read, seal string) deviceInvite {
	t.Helper()
	id, seed := bytes.Repeat([]byte{0xab}, 16), bytes.Repeat([]byte{1}, ed25519.SeedSize)
	now := w.clock.Now()
	p, err := join.NewDeviceInvite(bytes.NewReader(slices.Concat(id, seed)), now, tenant, deviceLabel, head)
	if err != nil {
		t.Fatal(err)
	}
	inviteKey, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, deviceLine := ed25519Signer(t)
	if read == "" {
		_, read = ed25519Signer(t)
	}
	sign := func(by ssh.Signer, namespace string, doc []byte) []byte {
		sig, err := sshsig.Sign(by, namespace, doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	inviteID := hex.EncodeToString(id)
	joinDoc, err := canon.Encode(agentdoc.DeviceJoin{InviteID: inviteID, Key: deviceLine, Kind: "software", ReadKey: read, SealKey: seal, Tenant: tenant, TS: uint64(now.Unix())}) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		t.Fatal(err)
	}
	stored := &ownerv1.StoredInvite{
		Invite: &commonv1.Signed{Payload: p.Document(), Sig: sign(w.read, agentdoc.NamespaceDeviceInvite, p.Document())},
		Join: &commonv1.Entry{Object: joinDoc, Sigs: [][]byte{
			sign(inviteKey, agentdoc.NamespaceDeviceJoin, joinDoc), sign(deviceKey, agentdoc.NamespaceDeviceJoin, joinDoc),
		}},
		Seal:  p.Seal(),
		State: ownerv1.InviteState_INVITE_STATE_JOINED,
	}
	w.inv.mu.Lock()
	defer w.inv.mu.Unlock()
	w.inv.stored[inviteID] = proto.Clone(stored).(*ownerv1.StoredInvite) //nolint:forcetypeassert // Clone returns the type it is given
	return deviceInvite{id: inviteID, doc: p.Document(), expires: p.Expires(), stored: stored, key: deviceKey.PublicKey()}
}

func (w *inviteWorld) approval(t *testing.T, d deviceInvite) *Approval {
	t.Helper()
	a, err := w.publisher().DeviceApproval(w.context(t), deviceLabel, join.Want{InviteID: d.id, Doc: d.doc}, d.expires)
	if err != nil {
		t.Fatalf("DeviceApproval: %v\n%s", err, w.out)
	}
	return a
}

func (w *inviteWorld) admitted(t *testing.T, a *Approval, d deviceInvite) *join.Joined {
	t.Helper()
	joined, err := a.Admit(w.context(t), d.stored)
	if err != nil {
		t.Fatalf("Admit: %v\n%s", err, w.out)
	}
	return joined
}

func TestADeviceJoinThatDoesNotFitTheHeadIsCancelledAndRevealsNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		read, seal func(t *testing.T, w *inviteWorld) string
		then       func(t *testing.T, d *policydoc.Doc)
		want       error
	}{
		{name: "a join that fits the head"},
		{name: "a label that another device took for other keys", want: policydoc.ErrInvalid,
			then: func(t *testing.T, d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: keyLineOf(t), Label: deviceLabel, Kind: "software"})...)
			}},
		{name: "a read key that is an admin key of the head", want: policydoc.ErrKey,
			read: func(t *testing.T, w *inviteWorld) string { return adminLine(w.headDoc(t), "phone") }},
		{name: "a seal key that is another read key's", want: policydoc.ErrKey,
			seal: func(t *testing.T, w *inviteWorld) string { return w.headSealKey(t) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			var read, seal string
			if tc.read != nil {
				read = tc.read(t, w)
			}
			if tc.seal != nil {
				seal = tc.seal(t, w)
			}
			d := w.holdDeviceInvite(t, w.followed(t), read, seal)
			if tc.then != nil {
				w.phonePublishes(t, func(doc *policydoc.Doc) { tc.then(t, doc) })
			}
			a := w.approval(t, d)
			_, err := a.Admit(t.Context(), d.stored)
			closeErr := a.Close()
			calls, _, cancels := w.inv.snapshot()
			if tc.want == nil {
				if err != nil || closeErr != nil || len(cancels) != 0 {
					t.Errorf("Admit = %v, Close = %v and the service took cancels %v, want a join that is admitted and no cancel", err, closeErr, cancels)
				}
				return
			}
			if !errors.Is(err, ErrDeviceRefused) || !errors.Is(err, tc.want) || !strings.Contains(err.Error(), "The invite's record is") {
				t.Errorf("Admit = %v, want %v around %v and the path of the invite's record", err, ErrDeviceRefused, tc.want)
			}
			if want := []cancelled{{d.id, ownerv1.CancelReason_CANCEL_REASON_OWNER}}; closeErr != nil || !slices.Equal(cancels, want) || slices.Contains(calls, "RevealInvite") {
				t.Errorf("Close = %v, the service took cancels %v and the calls %v, want the cancel %v and no reveal", closeErr, cancels, calls, want)
			}
		})
	}
}

func TestAJoinIsHeldToTheNewerHeadThatOpenFollows(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		forbidden bool
	}{
		{name: "a newer head that the join fits"},
		{name: "a newer head that forbids the join's seal key", forbidden: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			a, err := w.publisher().DeviceApproval(t.Context(), deviceLabel, join.Want{InviteID: deviceInviteID}, w.clock.Now().Add(time.Minute))
			if err != nil {
				t.Fatalf("DeviceApproval: %v\n%s", err, w.out)
			}
			other := otherDevice(t, w.headDoc(t))
			w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
			var seal string
			if tc.forbidden {
				seal = other.SealKey
			}
			d := w.holdDeviceInvite(t, w.followed(t), "", seal)
			opened, err := a.Open(t.Context(), d.stored, w.admitted(t, a, d))
			opened.Forget()
			closeErr := a.Close()
			calls, _, cancels := w.inv.snapshot()
			if !tc.forbidden {
				if err != nil || closeErr != nil || len(cancels) != 0 {
					t.Errorf("Open = %v, Close = %v and the service took cancels %v, want a join that opens and no cancel", err, closeErr, cancels)
				}
				return
			}
			if !errors.Is(err, ErrDeviceRefused) || !errors.Is(err, policydoc.ErrKey) || !strings.Contains(err.Error(), "The invite's record is") {
				t.Errorf("Open = %v, want %v around %v and the path of the invite's record", err, ErrDeviceRefused, policydoc.ErrKey)
			}
			if want := []cancelled{{d.id, ownerv1.CancelReason_CANCEL_REASON_OWNER}}; closeErr != nil || !slices.Equal(cancels, want) || slices.Contains(calls, "RevealInvite") {
				t.Errorf("Close = %v, the service took cancels %v and the calls %v, want the cancel %v and no reveal", closeErr, cancels, calls, want)
			}
		})
	}
}

func TestARerunAfterAFailedCancelRefusesTheSameJoinAndCancelsAgain(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	d := w.holdDeviceInvite(t, w.followed(t), adminLine(w.headDoc(t), "phone"), "")
	attempts := 0
	w.inv.cancelAnswer = func(*ownerv1.CancelInviteRequest) (*ownerv1.CancelInviteResponse, error) {
		attempts++
		if attempts == 1 {
			return nil, connect.NewError(connect.CodeUnavailable, "down")
		}
		return &ownerv1.CancelInviteResponse{State: ownerv1.InviteState_INVITE_STATE_CANCELLED}, nil
	}
	for run, cancelTakes := range []bool{false, true} {
		a := w.approval(t, d)
		if _, err := a.Admit(t.Context(), d.stored); !errors.Is(err, ErrDeviceRefused) {
			t.Fatalf("Admit of run %d = %v, want %v", run, err, ErrDeviceRefused)
		}
		if err := a.Close(); (err == nil) != cancelTakes {
			t.Errorf("Close of run %d = %v, want an error = %v", run, err, !cancelTakes)
		}
	}
	calls, _, cancels := w.inv.snapshot()
	owner := ownerv1.CancelReason_CANCEL_REASON_OWNER
	if want := []cancelled{{d.id, owner}, {d.id, owner}}; !slices.Equal(cancels, want) || slices.Contains(calls, "RevealInvite") {
		t.Errorf("the service took cancels %v and the calls %v, want %v and no reveal", cancels, calls, want)
	}
}

func TestADeviceApprovalRefusesALabelOutsideTheGrammarBeforeAnyCall(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	a, err := w.publisher().DeviceApproval(t.Context(), "Not A Label", join.Want{InviteID: strings.Repeat("ab", 16)}, w.clock.Now().Add(time.Minute))
	var usage *UsageError
	if a != nil || !errors.As(err, &usage) {
		t.Errorf("DeviceApproval = %v, %v, want no approval and a usage error", a, err)
	}
	if calls, _, _ := w.inv.snapshot(); len(calls) != 0 {
		t.Errorf("the service was called with %v, want no call", calls)
	}
}

func TestADeviceApprovalAsksSealPubBeforeEachOpen(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	d := w.holdDeviceInvite(t, w.followed(t), "", "")
	started := w.sealPubs(t)
	a := w.approval(t, d)
	if asked := w.sealPubs(t) - started; asked != 0 {
		t.Errorf("DeviceApproval asked the helper seal-pub %d times, want 0", asked)
	}
	joined := w.admitted(t, a, d)
	w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, "moved"))
	before := w.sealPubs(t)
	if _, err := a.Open(t.Context(), d.stored, joined); !errors.Is(err, keys.ErrSealKeyChanged) {
		t.Fatalf("Open = %v, want %v", err, keys.ErrSealKeyChanged)
	}
	if asked := w.sealPubs(t) - before; asked != 1 || slices.Contains(w.helperCalls(t), "open-seal") {
		t.Errorf("the helper was asked seal-pub %d times by Open and took %v, want 1 and no open-seal", asked, w.helperCalls(t))
	}
}

func appSealedWorld(t *testing.T) *world {
	t.Helper()
	w := newAppWorld(t, macFirst)
	w.app.admin = w.helper
	key, err := sealKeyFor(ownSeal).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, ownSeal))
	w.helper.set(t, signertest.SealKeyEnv, signertest.SealKeySetting(key))
	if _, err := w.publisher().PublishApp(w.context(t), ""); err != nil {
		t.Fatalf("the first publish: %v\n%s", err, w.out)
	}
	if w.read, err = ssh.NewSignerFromKey(signertest.OtherPrivateKey()); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestADeviceWhoseReadKeyTheAppHoldsOpensItsSealThroughItsSigner(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		answer string
		want   error
	}{
		{name: "a signer that answers the head's seal key and opens the entry"},
		{name: "a signer that answers another seal key than the head's", answer: sealKeyNamed(t, "moved"), want: keys.ErrSealKeyChanged},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, appSealedWorld(t))
			d := w.holdDeviceInvite(t, w.followed(t), "", "")
			a := w.approval(t, d)
			joined := w.admitted(t, a, d)
			if tc.answer != "" {
				w.helper.set(t, signertest.SealPubEnv, tc.answer)
			}
			opened, err := a.Open(w.context(t), d.stored, joined)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || slices.Contains(w.helperCalls(t), "open-seal") {
					t.Errorf("Open = %v after the signer was asked %v, want %v and no open-seal", err, w.helperCalls(t), tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Open: %v\n%s", err, w.out)
			}
			expected, err := a.Reveal(w.context(t), opened)
			if err != nil {
				t.Fatalf("Reveal: %v\n%s", err, w.out)
			}
			expected.Forget()
			if calls, _, _ := w.inv.snapshot(); !slices.Contains(calls, "RevealInvite") || !slices.Contains(w.helperCalls(t), "open-seal") {
				t.Errorf("the service was called with %v and the signer with %v, want a reveal after an open-seal", calls, w.helperCalls(t))
			}
		})
	}
}

func TestAHelperAboveThreshold1RevealsNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		world     func(t *testing.T) *world
		threshold uint64
		want      error
	}{
		{name: "a helper's admin key at a threshold of 2", world: sealedWorld, threshold: 2, want: ErrHelperQuorum},
		{name: "a helper's admin key at a threshold of 1", world: sealedWorld, threshold: 1},
		{name: "a key that tilism holds at a threshold of 2", world: cliSealedWorld, threshold: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := inviteWorldOn(t, tc.world(t))
			if tc.threshold > 1 {
				w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = tc.threshold })
			}
			d := w.holdDeviceInvite(t, w.followed(t), "", "")
			a := w.approval(t, d)
			opened, err := a.Open(t.Context(), d.stored, w.admitted(t, a, d))
			if err != nil {
				t.Fatalf("Open: %v\n%s", err, w.out)
			}
			expected, err := a.Reveal(t.Context(), opened)
			expected.Forget()
			if !errors.Is(err, tc.want) {
				t.Errorf("Reveal = %v, want %v", err, tc.want)
			}
			if calls, _, _ := w.inv.snapshot(); slices.Contains(calls, "RevealInvite") != (tc.want == nil) {
				t.Errorf("the service was called with %v, want a reveal = %v", calls, tc.want == nil)
			}
		})
	}
}

func TestTheDeviceCodeUsesThisRunsVerifiedHead(t *testing.T) {
	t.Parallel()
	for _, moved := range []bool{false, true} {
		t.Run(map[bool]string{false: "the head did not move", true: "the head moved after the invite was made"}[moved], func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			inviteHead := w.followed(t)
			d := w.holdDeviceInvite(t, inviteHead, "", "")
			if moved {
				w.phonePublishes(t, func(doc *policydoc.Doc) { doc.AdminThreshold = 2 })
			}
			runHead := w.followed(t)
			a := w.approval(t, d)
			opened, err := a.Open(t.Context(), d.stored, w.admitted(t, a, d))
			if err != nil {
				t.Fatalf("Open: %v\n%s", err, w.out)
			}
			if got := a.HeadMoved(opened); got != moved {
				t.Errorf("HeadMoved = %v, want %v", got, moved)
			}
			expected, err := a.Reveal(t.Context(), opened)
			if err != nil {
				t.Fatalf("Reveal: %v\n%s", err, w.out)
			}
			defer expected.Forget()
			w.inv.mu.Lock()
			reveal := w.inv.reveals[0]
			w.inv.mu.Unlock()
			codeOver := func(head policydoc.Parsed) []byte {
				code, err := agentdoc.DeviceInviteCode(tenant, d.id, reveal.GetDevice(), d.key, reveal.GetReveal(), head.Hash())
				if err != nil {
					t.Fatal(err)
				}
				return []byte(code)
			}
			if moved {
				if _, err := a.Check(t.Context(), expected, codeOver(inviteHead)); !errors.Is(err, join.ErrMismatch) {
					t.Errorf("Check of the code over the invite's head = %v, want %v", err, join.ErrMismatch)
				}
			}
			if m, err := a.Check(t.Context(), expected, codeOver(runHead)); err != nil || m.Flow() != agentdoc.FlowDeviceInvite {
				t.Errorf("Check of the code over this run's head = %v, %v, want the match of a device invite", m.Flow(), err)
			}
		})
	}
}

func TestADeviceRunsRefusalsAdviseTheDeviceCommands(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(t *testing.T, w *inviteWorld, a *Approval, d deviceInvite) error
		says string
	}{
		{name: "a 2nd open invite under the label", call: func(t *testing.T, w *inviteWorld, a *Approval, d deviceInvite) error {
			w.inv.hold(strings.Repeat("ee", 16), deviceLabel, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
			_, err := a.Admit(t.Context(), d.stored)
			return err
		}},
		{name: "an invite that the service served with no seal", call: func(t *testing.T, _ *inviteWorld, a *Approval, d deviceInvite) error {
			d.stored.Seal = nil
			_, err := a.Admit(t.Context(), d.stored)
			return err
		}},
		{name: "an invite that was cancelled while the run waited", call: func(t *testing.T, w *inviteWorld, a *Approval, d deviceInvite) error {
			w.inv.setState(t, d.id, ownerv1.InviteState_INVITE_STATE_CANCELLED)
			_, err := a.WaitJoined(t.Context(), w.clock.Now().Add(time.Minute))
			return err
		}, says: "by running tilism device approve " + deviceLabel + " --json --cancel in another terminal"},
		{name: "a reveal for an invite that is no longer joined", call: func(t *testing.T, w *inviteWorld, a *Approval, d deviceInvite) error {
			opened, err := a.Open(t.Context(), d.stored, w.admitted(t, a, d))
			if err != nil {
				t.Fatalf("Open: %v\n%s", err, w.out)
			}
			w.inv.reopen(t, d.id)
			_, err = a.Reveal(t.Context(), opened)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			d := w.holdDeviceInvite(t, w.followed(t), "", "")
			err := tc.call(t, w, w.approval(t, d), d)
			if err == nil || !strings.Contains(err.Error(), "tilism device add "+deviceLabel) || !strings.Contains(err.Error(), tc.says) || strings.Contains(err.Error(), "agent") {
				t.Errorf("the refusal is %v, want advice that names tilism device add %s, %q and no word of the agent's flow", err, deviceLabel, tc.says)
			}
		})
	}
}

const (
	endedInviteID = "e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0"
	openInviteID  = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
)

func (w *inviteWorld) approveDevice(t *testing.T, id string, act func(*DeviceArgs)) (DeviceResult, error) {
	t.Helper()
	args := DeviceArgs{Label: deviceLabel, InviteID: id, Wait: time.Second}
	if act != nil {
		act(&args)
	}
	return w.publisher().ApproveDevice(t.Context(), args)
}

func (w *inviteWorld) approveRecord(t *testing.T, label, id string) (join.ApproveRecord, bool) {
	t.Helper()
	store, err := join.OpenDeviceInvites(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	rec, found, err := store.ReadApprove(label, id)
	if err != nil {
		t.Fatal(err)
	}
	return rec, found
}

func TestDeviceApproveWithAnotherInvitesIDActsOnNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		act  func(a *DeviceArgs)
	}{
		{"no act flag", nil},
		{"--continue", func(a *DeviceArgs) { a.Continue = true }},
		{"--code-stdin", func(a *DeviceArgs) { a.CodeStdin = true }},
		{"--code-file", func(a *DeviceArgs) { a.CodeFile = "/app/code" }},
		{"--cancel", func(a *DeviceArgs) { a.Cancel = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			open := w.holdDeviceInvite(t, w.followed(t), "", "")
			w.inv.reopen(t, open.id)
			first, err := w.approveDevice(t, "", nil)
			if _, found := w.approveRecord(t, deviceLabel, open.id); err != nil || first.Waiting != DeviceWaitJoin || !found {
				t.Fatalf("the approval of the open invite returned %+v, %v, want the wait for its join and its record\n%s", first, err, w.out)
			}
			w.inv.hold(endedInviteID, deviceLabel, ownerv1.InviteState_INVITE_STATE_EXPIRED, w.clock.Now())
			calls, _, _ := w.inv.snapshot()
			w.in.type_("AAAA-AAAA\n")
			res, err := w.approveDevice(t, endedInviteID, tc.act)
			if err == nil || !strings.Contains(err.Error(), "the open invite "+open.id) || !strings.Contains(err.Error(), "not the invite "+endedInviteID) {
				t.Errorf("the run returned %+v, %v, want the refusal that names the open invite %s", res, err, open.id)
			}
			w.refusedBeforeTheInvite(t, len(calls))
		})
	}
}

func TestDeviceApproveWithAnEndedIDPrintsItsEnd(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	d := w.holdDeviceInvite(t, w.followed(t), "", "")
	w.inv.reopen(t, d.id)
	if res, err := w.approveDevice(t, "", nil); err != nil || res.Waiting != DeviceWaitJoin || res.Invite.ID != d.id {
		t.Fatalf("the first run returned %+v, %v, want the wait for the join of %s\n%s", res, err, d.id, w.out)
	}
	w.inv.setState(t, d.id, ownerv1.InviteState_INVITE_STATE_EXPIRED)
	w.inv.hold(endedInviteID, deviceLabel, ownerv1.InviteState_INVITE_STATE_CANCELLED, w.clock.Now())
	res, err := w.approveDevice(t, d.id, nil)
	if err != nil || res.End != DeviceEndExpired || res.Invite.ID != d.id {
		t.Errorf("the run with the ID returned %+v, %v, want the end %q of %s", res, err, DeviceEndExpired, d.id)
	}
}

func TestDeviceApproveNamesTheDeviceThatMadeTheInviteAndWhen(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	head := w.followed(t)
	d := w.holdDeviceInvite(t, head, "", "")
	w.inv.reopen(t, d.id)
	var maker string
	for _, k := range head.Doc().ReadKeys.All() {
		if names.SameKey(k.Key, lineOf(w.read.PublicKey())) {
			maker = k.Device
		}
	}
	inv, err := agentdoc.DecodeDeviceInvite(d.doc)
	if err != nil || maker == "" {
		t.Fatalf("the invite decodes with %v and its read key's device is %q, want an invite and a device", err, maker)
	}
	want := Inviter{Device: maker, At: time.Unix(int64(inv.TS), 0)} //nolint:gosec // G115: DecodeDeviceInvite holds ts to 2^53-1
	res, err := w.approveDevice(t, "", nil)
	if err != nil || res.Invite.InvitedBy == nil || *res.Invite.InvitedBy != want {
		t.Fatalf("the run returned %+v, %v, want an invite made by %+v", res, err, want)
	}
	if rec, found := w.approveRecord(t, deviceLabel, d.id); !found || rec.InvitedBy != maker {
		t.Errorf("the record names the inviting device %q, want %q", rec.InvitedBy, maker)
	}
	var said bytes.Buffer
	saidCode(&said, res)
	if got := said.String(); !strings.Contains(got, "Your device "+maker+" made this invite at "+hhmm(want.At)) || !strings.HasSuffix(got, "Type the pairing code that the new device shows: ") {
		t.Errorf("the terminal says %q, want the inviting device and the time before the question", got)
	}
	if got, revoke := said.String(), "tilism key revoke "+maker; !strings.Contains(got, revoke) {
		t.Errorf("the terminal says %q, want the way to remove the inviting device's key, %q", got, revoke)
	}
}

func TestDeviceApproveRefusesAServedInviteOfAnotherID(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	d := w.holdDeviceInvite(t, w.followed(t), "", "")
	w.inv.mu.Lock()
	served, ok := w.inv.stored[d.id]
	if !ok {
		t.Fatalf("the service holds no invite %s", d.id)
	}
	w.inv.stored[openInviteID] = served
	delete(w.inv.stored, d.id)
	w.inv.mu.Unlock()
	res, err := w.approveDevice(t, "", nil)
	if !errors.Is(err, join.ErrNotThisInvite) {
		t.Fatalf("the run returned %+v, %v, want %v", res, err, join.ErrNotThisInvite)
	}
	_, listed := w.approveRecord(t, deviceLabel, openInviteID)
	if _, served := w.approveRecord(t, deviceLabel, d.id); listed || served {
		t.Error("the run recorded the invite, want no record")
	}
}

func TestEveryApproverRefusesATenantWith2OpenInvitesForTheName(t *testing.T) {
	t.Parallel()
	heldOpen := func(w *inviteWorld) {
		w.inv.hold(openInviteID, deviceLabel, ownerv1.InviteState_INVITE_STATE_OPEN, w.clock.Now())
	}
	heldBoth := func(w *inviteWorld) {
		heldOpen(w)
		w.inv.hold(endedInviteID, deviceLabel, ownerv1.InviteState_INVITE_STATE_JOINED, w.clock.Now())
	}
	tests := []struct {
		name string
		run  func(t *testing.T, w *inviteWorld) error
		is   error
	}{
		{"agent approve", func(t *testing.T, w *inviteWorld) error {
			heldBoth(w)
			return w.publisher().ApproveAgent(t.Context(), deviceLabel)
		}, ErrOpenInvites},
		{"device add at step 6", func(t *testing.T, w *inviteWorld) error {
			file := deviceFile(t)
			if _, err := w.addDevice(t, DeviceArgs{Label: deviceLabel, File: file}); err != nil {
				t.Fatalf("AddDevice: %v\n%s", err, w.out)
			}
			w.deviceJoins(t, file, "")
			heldOpen(w)
			_, err := w.addDevice(t, DeviceArgs{Label: deviceLabel, File: file, Wait: time.Minute})
			return err
		}, ErrOtherOpenInvite},
		{"device approve at step 4", func(t *testing.T, w *inviteWorld) error {
			heldBoth(w)
			_, err := w.approveDevice(t, "", nil)
			return err
		}, ErrOpenInvites},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			if err := tc.run(t, w); !errors.Is(err, tc.is) {
				t.Fatalf("the run returned %v, want %v", err, tc.is)
			}
			if w.reveals() != 0 {
				t.Errorf("the service took %d reveals, want none", w.reveals())
			}
			if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.InvitePinsDir)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the pin store is there (%v), want it never opened", err)
			}
		})
	}
}

func sealLeavesThisDeviceOut(t *testing.T) (*inviteWorld, deviceInvite) {
	t.Helper()
	w := inviteWorldOn(t, publishedWorld(t))
	other := otherDevice(t, w.headDoc(t))
	w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) })
	d := w.holdDeviceInvite(t, w.followed(t), "", "")
	w.inv.reopen(t, d.id)
	return w, d
}

func TestDeviceApproveRefusesASealWithoutThisDeviceBeforeTheWait(t *testing.T) {
	t.Parallel()
	w, _ := sealLeavesThisDeviceOut(t)
	res, err := w.approveDevice(t, "", nil)
	if err == nil || !errors.Is(err, bundle.ErrScope) || !strings.Contains(err.Error(), "Approve it on a device that the seal names") {
		t.Fatalf("the run returned %+v, %v, want %v that names the next step", res, err, bundle.ErrScope)
	}
	if calls, _, _ := w.inv.snapshot(); slices.Contains(calls, "WaitInvite") {
		t.Errorf("the service took %v, want no WaitInvite", calls)
	}
}

func TestDeviceApproveCancelsWithoutASealEntry(t *testing.T) {
	t.Parallel()
	w, d := sealLeavesThisDeviceOut(t)
	res, err := w.approveDevice(t, "", func(a *DeviceArgs) { a.Cancel = true })
	if err != nil || res.End != DeviceEndCancelled || res.Invite.ID != d.id {
		t.Fatalf("the run returned %+v, %v, want the end %q of %s\n%s", res, err, DeviceEndCancelled, d.id, w.out)
	}
	if _, _, cancels := w.inv.snapshot(); !slices.Equal(cancels, []cancelled{{d.id, ownerv1.CancelReason_CANCEL_REASON_OWNER}}) {
		t.Errorf("the service took the cancels %v, want 1 of %s with the reason OWNER", cancels, d.id)
	}
}

func (f *coordinatorFake) lagsAt(version uint64) (catchUp func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	head, above := f.head, map[uint64]*commonv1.Entry{}
	for v, entry := range f.stored {
		if v > version {
			above[v] = entry
			delete(f.stored, v)
		}
	}
	f.head = f.stored[version]
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.head = head
		maps.Copy(f.stored, above)
	}
}

func TestDeviceApproveFollowsTheNewerHeadOfASealUnderTheLockThatItHolds(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	other := otherDevice(t, w.headDoc(t))
	newer := w.phonePublishes(t, func(d *policydoc.Doc) { d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...) }).Version
	record := w.followerRecord(t)
	d := w.holdDeviceInvite(t, w.followedAhead(t), "", "")
	w.putFollowerRecord(t, record)
	w.inv.reopen(t, d.id)
	catchUp := w.co.lagsAt(newer - 1)
	w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		catchUp()
		return s, nil
	}
	if res, err := w.approveDevice(t, "", nil); err != nil || res.Waiting != DeviceWaitJoin {
		t.Errorf("the run returned %+v, %v, want the wait for the join of the invite of the newer head\n%s", res, err, w.out)
	}
	if got := w.state(t).Head.Version; got != newer {
		t.Errorf("the owner state follows version %d after the run, want %d, the seal's", got, newer)
	}
}

func TestDeviceApproveOfAnInviteThatThisDeviceMadeKeepsItsAddRecord(t *testing.T) {
	t.Parallel()
	w := inviteWorldOn(t, sealedWorld(t))
	made, file := w.madeDevice(t)
	d := w.deviceJoins(t, file, "")
	args := DeviceArgs{Label: newDevice, Wait: time.Minute}
	if res, err := w.publisher().ApproveDevice(t.Context(), args); err != nil || res.Waiting != DeviceWaitCode {
		t.Fatalf("the first approve run returned %+v, %v, want the wait for the code\n%s", res, err, w.out)
	}
	w.typesTheRevealedCodeOf(d)
	args.InviteID, args.CodeStdin = made.Invite.ID, true
	p := w.publisher()
	p.Admin.In = &endsBeforeRead{Reader: p.Admin.In, end: func() {
		if _, err := w.addDevice(t, DeviceArgs{Label: newDevice, File: file, Cancel: true}); err != nil {
			t.Errorf("device add --cancel: %v\n%s", err, w.out)
		}
	}}
	signed := len(w.asked(t))
	res, err := p.ApproveDevice(t.Context(), args)
	if rec, _ := w.addRecord(t, newDevice); err != nil || res.End != DeviceEndCancelled || rec.End != DeviceEndCancelled {
		t.Fatalf("the approve run returned %+v, %v and the add record holds the end %q, want the end %q of the cancel\n%s", res, err, rec.End, DeviceEndCancelled, w.out)
	}
	_, found := w.approveRecord(t, newDevice, made.Invite.ID)
	if asked, got := w.signedSince(t, signed), adminLine(w.headDoc(t), newDevice); found || slices.Contains(asked, "sign-publish") || w.pending(t) || got != "" {
		t.Errorf("an approve record is there: %v, the helper was asked %v, a publish is kept: %v, and the head gives %s the admin key %q, want no record, no sign-publish, nothing kept and none", found, asked, w.pending(t), newDevice, got)
	}
}

func TestANoAtTheWarningRevealsNothing(t *testing.T) {
	t.Parallel()
	w := newInviteWorld(t)
	_, file := w.madeDevice(t)
	w.deviceJoins(t, file, "")
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	w.in.type_("n\n")
	err := w.publisher().ApproveDeviceInTerminal(t.Context(), newDevice, time.Minute)
	if _, _, cancels := w.inv.snapshot(); err == nil || !strings.Contains(err.Error(), "ended "+DeviceEndCancelled) || w.reveals() != 0 || len(cancels) != 1 {
		t.Errorf("the run returned %v after %d reveals and %d cancels, want the end %q after none and 1\n%s", err, w.reveals(), len(cancels), DeviceEndCancelled, w.out)
	}
}
