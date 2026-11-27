package publish

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func newHelperAddWorld(t *testing.T) (*inviteWorld, *agentWorld) {
	t.Helper()
	aw := agentWorldOn(t, sealedWorld(t))
	return inviteWorldOn(t, aw.world), aw
}

func servesOwnEntryTampered(device string) func(held, served *ownerv1.StoredInvite) error {
	return func(held, served *ownerv1.StoredInvite) error {
		s, err := agentdoc.DecodeSeal(held.GetSeal())
		if err != nil {
			return err
		}
		var entries []agentdoc.SealEntry
		for _, e := range s.Recipients.All() {
			entries = append(entries, e)
		}
		i := slices.IndexFunc(entries, func(e agentdoc.SealEntry) bool { return e.Device == device })
		if i < 0 {
			return errors.New("the seal has no entry for this device")
		}
		raw, err := base64.StdEncoding.DecodeString(entries[i].Sealed)
		if err != nil {
			return err
		}
		raw[len(raw)-1] ^= 1
		entries[i].Sealed = base64.StdEncoding.EncodeToString(raw)
		s.Recipients = canon.NewList(entries...)
		seal, err := canon.Encode(&s)
		if err != nil {
			return err
		}
		held.Seal, served.Seal = seal, seal
		return nil
	}
}

func (w *inviteWorld) ownNonce(t *testing.T) []byte {
	t.Helper()
	sent, head := w.sentInvite(t), w.headDoc(t)
	verified, err := agentdoc.VerifyInvite(t.Context(), w.verifier, policydoc.NamespaceKeys(head), tenant, sent.GetInvite().GetPayload(), sent.GetInvite().GetSig())
	if err != nil {
		t.Fatal(err)
	}
	key, err := sealKeyFor(ownSeal).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := agentdoc.OpenInvite(verified, head, "mac", key, sent.GetSeal())
	if err != nil {
		t.Fatal(err)
	}
	return nonce
}

func TestAHelperDeviceApprovesThroughOpenSealAndCancelsOnlyOnSeal(t *testing.T) {
	t.Parallel()
	opened := []string{"pub", "seal-pub", "open-seal"}
	tests := []struct {
		name      string
		prepare   func(t *testing.T, w *inviteWorld)
		onJoined  func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error
		wantErr   error
		published bool
		cancelled ownerv1.CancelReason
		after     []string
		otherE    bool
	}{
		{name: "the helper opens the entry and the owner approves", published: true, after: opened},
		{name: "the helper's entry does not open under its seal key", wantErr: agentdoc.ErrSeal, cancelled: ownerv1.CancelReason_CANCEL_REASON_MISMATCH, after: opened,
			onJoined: func(*testing.T, *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				return servesOwnEntryTampered("mac")
			}},
		{name: "the helper answers an E that misses its commitment", wantErr: agentdoc.ErrSeal, cancelled: ownerv1.CancelReason_CANCEL_REASON_MISMATCH, after: opened, otherE: true,
			prepare: func(t *testing.T, w *inviteWorld) {
				w.helper.set(t, signertest.FaultEnv, signertest.FaultOpenSealOtherNonce)
			}},
		{name: "the helper answers open-seal with unknown command", wantErr: signer.ErrHelper, after: opened,
			prepare: func(t *testing.T, w *inviteWorld) { w.helper.set(t, signertest.SealKeyEnv, "") }},
		{name: "the helper fails for a reason of its own", wantErr: signer.ErrHelper, after: opened,
			prepare: func(t *testing.T, w *inviteWorld) { w.helper.set(t, signertest.FaultEnv, signertest.FaultOpenSealFail) }},
		{name: "the helper refuses the entry as Scope", wantErr: signer.ErrHelper, after: opened,
			prepare: func(t *testing.T, w *inviteWorld) {
				other, err := sealKeyFor("another").ECDH()
				if err != nil {
					t.Fatal(err)
				}
				w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, ownSeal))
				w.helper.set(t, signertest.SealKeyEnv, signertest.SealKeySetting(other))
			}},
		{name: "the helper answers a line that is not the nonce", wantErr: signer.ErrHelperOutput, after: opened,
			prepare: func(t *testing.T, w *inviteWorld) {
				w.helper.set(t, signertest.FaultEnv, signertest.FaultOpenSealGarbage)
			}},
		{name: "the helper's seal key moved after the invite was signed", wantErr: keys.ErrSealKeyChanged, after: opened[:2],
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				moved := w.helper.setLater(t, signertest.SealPubEnv, sealKeyNamed(t, "moved"))
				return func(*ownerv1.StoredInvite, *ownerv1.StoredInvite) error { return moved() }
			}},
		{name: "a seal for another invite", wantErr: bundle.ErrScope,
			onJoined: func(t *testing.T, w *inviteWorld) func(held, served *ownerv1.StoredInvite) error {
				head := w.headDoc(t)
				return servesSeal(func(inv agentdoc.Invite) ([]byte, error) {
					inv.InviteID = strings.Repeat("ab", 16)
					return sealFor(inv, head)
				})
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := newHelperAddWorld(t)
			var token bytes.Buffer
			w.admin.Out = &token
			var onJoined func(held, served *ownerv1.StoredInvite) error
			if tc.onJoined != nil {
				onJoined = tc.onJoined(t, w)
			}
			w.joinsAtTheFirstWait(t, &token, strings.ToLower, "y\n", onJoined)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			before := len(w.helperCalls(t))
			err := w.publisher().AddAgent(t.Context(), w.name)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Fatalf("AddAgent = %v, want %v\n%s", err, tc.wantErr, w.out)
			}
			if _, held := w.headDoc(t).Agents.Get(w.name); held != tc.published {
				t.Errorf("the head holds the agent = %v, want %v", held, tc.published)
			}
			_, _, cancels := w.inv.snapshot()
			wantCancels := 0
			if tc.cancelled != ownerv1.CancelReason_CANCEL_REASON_UNSPECIFIED {
				wantCancels = 1
			}
			if len(cancels) != wantCancels || (wantCancels == 1 && cancels[0].reason != tc.cancelled) {
				t.Errorf("the service took cancels %v, want %d with the reason %v", cancels, wantCancels, tc.cancelled)
			}
			w.inv.mu.Lock()
			revealed := len(w.inv.reveals) > 0
			w.inv.mu.Unlock()
			if revealed != tc.published || (!tc.published && strings.Contains(w.out.String(), codePrompt)) {
				t.Errorf("this device revealed = %v and asked for the code = %v, want both only when it publishes", revealed, strings.Contains(w.out.String(), codePrompt))
			}
			sent, decodeErr := agentdoc.DecodeInvite(w.sentInvite(t).GetInvite().GetPayload())
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			pins, pinsErr := join.OpenPins(w.paths.Owner, w.clock.Now())
			if pinsErr != nil {
				t.Fatal(pinsErr)
			}
			if n, missErr := pins.Misses(sent.InviteID); missErr != nil || n != 0 {
				t.Errorf("the pin store counts %d misses (%v), want none", n, missErr)
			}
			calls := w.helperCalls(t)[before:]
			sign := slices.Index(calls, "sign")
			if sign < 0 {
				t.Fatalf("the helper took %v, with no sign of the invite", calls)
			}
			if after := calls[sign+1:]; len(after) < len(tc.after) || !slices.Equal(after[:len(tc.after)], tc.after) || (!tc.published && len(after) != len(tc.after)) {
				t.Errorf("after the invite's sign the helper took %v, want %v first, and nothing else unless the run publishes", after, tc.after)
			}
			e := w.ownNonce(t)
			spellings := []string{base64.StdEncoding.EncodeToString(e), hex.EncodeToString(e)}
			if tc.otherE {
				e[0] ^= 1
				spellings = append(spellings, base64.StdEncoding.EncodeToString(e), hex.EncodeToString(e))
			}
			log, logErr := os.ReadFile(w.helper.logPath)
			if logErr != nil {
				t.Fatal(logErr)
			}
			// The message names the spelling by its index and never the nonce, which a failed run's log keeps.
			for i, s := range spellings {
				if strings.Contains(w.out.String(), s) || strings.Contains(token.String(), s) || (err != nil && strings.Contains(err.Error(), s)) || bytes.Contains(log, []byte(s)) {
					t.Errorf("the run said, printed, returned or logged this device's E in spelling %d (base64 and hex, then the answered E's)", i)
				}
			}
		})
	}
}
