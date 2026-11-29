package publish

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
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
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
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
		Invite: &commonv1.Signed{Payload: p.Document(), Sig: sign(w.phone, agentdoc.NamespaceDeviceInvite, p.Document())},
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
	a, err := w.publisher().DeviceApproval(t.Context(), deviceLabel, join.Want{InviteID: d.id, Doc: d.doc}, d.expires)
	if err != nil {
		t.Fatalf("DeviceApproval: %v\n%s", err, w.out)
	}
	return a
}

func (w *inviteWorld) admitted(t *testing.T, a *Approval, d deviceInvite) *join.Joined {
	t.Helper()
	joined, err := a.Admit(t.Context(), d.stored)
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
		}, says: "by running tilism device approve " + deviceLabel + " --cancel in another terminal"},
		{name: "a reveal for an invite that is no longer joined", call: func(t *testing.T, w *inviteWorld, a *Approval, d deviceInvite) error {
			opened, err := a.Open(t.Context(), d.stored, w.admitted(t, a, d))
			if err != nil {
				t.Fatalf("Open: %v\n%s", err, w.out)
			}
			w.inv.setState(t, d.id, ownerv1.InviteState_INVITE_STATE_OPEN)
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
