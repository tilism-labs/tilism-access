package keys

import (
	"errors"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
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
		{"a head that gives none to a device whose read key the app holds", inApp, sealHead(t, s), "", ErrSealKeyInApp},
		{"a head that gives none to a device that a signer helper signs for", helper, sealHead(t, s), "", errSealKeyByHelper},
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
