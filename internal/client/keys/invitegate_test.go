package keys

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestInviteDeviceRefusesADeviceWhoseReadKeyHasNoSealKeyInItsHead(t *testing.T) {
	_, adminKey := newReadKeyPair(t)
	_, readKey := newReadKeyPair(t)
	s := State{Keys: []Key{{Label: "laptop", Pub: keyLine(adminKey), Kind: signer.StorageSoftware, Signer: signer.Config{Kind: signer.KindFile}}},
		ReadKey: keyLine(readKey), ReadKeyStore: "fake-store"}
	withSeal := sealHead(t, s)
	withSeal.ReadKeys = withOwnSealKey(withSeal.ReadKeys, s, sealKeyOf(scalarKey(t, 0x31).PublicKey()))
	thresholdTwo := sealHead(t, s)
	thresholdTwo.AdminThreshold = 2
	with := func(change func(*State)) State {
		c := s
		c.Keys = slices.Clone(s.Keys)
		change(&c)
		return c
	}
	helper := with(func(c *State) { c.Keys[0].Signer = signer.Config{Kind: signer.KindExec} })
	inApp := with(func(c *State) { c.ReadKeyStore = appReadKeyStore })
	noOwnKey := with(func(c *State) { c.Keys[0].Kind = kindRecovery })
	tests := []struct {
		name   string
		s      State
		head   policydoc.Doc
		device string
		want   error
	}{
		{"a head that gives the read key a seal key", s, withSeal, "laptop", nil},
		{"a head that gives it none", s, sealHead(t, s), "", errSealKeyByPublish},
		{"a head that gives it none at a threshold of 2", s, thresholdTwo, "", errSealKeyByQuorum},
		{"a head that gives none to a device whose read key the app holds", inApp, sealHead(t, s), "", errSealKeyByHelper},
		{"a head that gives none to a device that a signer helper signs for", helper, sealHead(t, s), "", errSealKeyByHelper},
		{"a head that gives none to a device that a signer helper signs for at a threshold of 2", helper, thresholdTwo, "", errSealKeyByHelperQuorum},
		{"a head that gives none to a device with no admin key of its own", noOwnKey, sealHead(t, s), "", errSealKeyNoOwnKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			device, err := tc.s.InviteDevice(tc.head)
			if device != tc.device || !errors.Is(err, tc.want) || (tc.want != nil && !errors.Is(err, ErrNoSealKey)) {
				t.Errorf("InviteDevice = %q, %v; want %q, %v, which is ErrNoSealKey", device, err, tc.device, tc.want)
			}
		})
	}
}

func TestCheckHelperSealKeyStopsWhenTheHelperAnswersAnotherSealKey(t *testing.T) {
	sealKey, other := sealKeyOf(scalarKey(t, 0x31).PublicKey()), sealKeyOf(scalarKey(t, 0x32).PublicKey())
	_, readKey := newReadKeyPair(t)
	mac := execKeyOf(t, strings.Fields(helper(t)), signer.StorageSoftware)
	tests := []struct {
		name   string
		key    func(w *world) Key
		state  func(t *testing.T, s *State)
		answer string
		fault  string
		device string
		want   error
		says   string
	}{
		{name: "a helper that answers the head's seal key", answer: sealKey, device: "mac"},
		{name: "a helper that answers another seal key than the head's and state.json's", answer: other, want: ErrSealKeyChanged,
			says: `"mac" makes and approves invites again once a publish records the signer's seal key. Run tilism publish`},
		{name: "a helper that answers unknown command", want: ErrSealKeyChanged,
			says: `holds no seal key, as it answers seal-pub with unknown command, so "mac" makes and approves no invite until its signer answers seal-pub`},
		{name: "a helper that fails", answer: sealKey, fault: signertest.FaultFail, want: signer.ErrHelper},
		{name: "a device whose seal key this CLI holds", key: skKey, device: "laptop"},
		{name: "an app's device whose admin key is marked for removal, which leaves its recovery exec key to sign", answer: sealKey,
			want: errHelperDoesNotSign, state: func(t *testing.T, s *State) {
				_, recoveryPub := newReadKeyPair(t)
				recovery := mac
				recovery.Label, recovery.Pub, recovery.Kind = "recovery-1", keyLine(recoveryPub), kindRecovery
				s.Keys, s.ReadKeyStore = append(s.Keys, recovery), appReadKeyStore
				if err := s.MarkRemoving(s.Keys[0].Pub); err != nil {
					t.Fatal(err)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(signertest.SealPubEnv, tc.answer)
			t.Setenv(signertest.FaultEnv, tc.fault)
			w := newWorld(t, "", presence)
			own := mac
			if tc.key != nil {
				own = tc.key(w)
			}
			s := State{Keys: []Key{own}, ReadKey: keyLine(readKey), ReadKeyStore: w.stores.Name(), SealKey: sealKey}
			if tc.state != nil {
				tc.state(t, &s)
			}
			head := sealHead(t, s)
			head.ReadKeys = withOwnSealKey(head.ReadKeys, s, sealKey)
			device, err := w.admin.CheckHelperSealKey(t.Context(), s, head)
			if device != tc.device || !errors.Is(err, tc.want) || (err != nil && !strings.Contains(err.Error(), tc.says)) {
				t.Errorf("CheckHelperSealKey = %q, %v; want %q, %v, saying %q", device, err, tc.device, tc.want, tc.says)
			}
			if !errors.Is(tc.want, ErrSealKeyChanged) && errors.Is(err, ErrSealKeyChanged) {
				t.Errorf("CheckHelperSealKey = %v, a verdict on the seal key from a helper that gave none", err)
			}
		})
	}
}
