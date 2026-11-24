package keys

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

func TestOwnerSetupMakesTheDeviceKeyOfAStateThatOnlyHoldsAnotherDevicesKey(t *testing.T) {
	tests := []struct {
		name  string
		input string
		run   func(t *testing.T, w *world) error
		want  []string
	}{
		{"the key step of an app's key", "", func(t *testing.T, w *world) error { return w.initAppKey(t, "mac", helperPubFile(t), "--json") },
			append([]string{"phone", "mac"}, recoveryLabels[:]...)},
		{"the key step in a terminal", "1\nlaptop\n" + pressEnter, func(t *testing.T, w *world) error { return w.initOwner(t) },
			append([]string{"phone", "laptop"}, recoveryLabels[:]...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, presence)
			other, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, presence)
			if err != nil {
				t.Fatal(err)
			}
			phone := Key{Label: "phone", Pub: keyLine(other.PublicKey()), Storage: kindDevice, Kind: kindDevice}
			w.saveWithReadKey(t, []Key{phone})
			if err := tc.run(t, w); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("init owner = %v, want it to wait for the account token", err)
			}
			s := w.ownerState(t)
			var got []string
			for _, k := range s.Keys {
				got = append(got, k.Label)
			}
			if !slices.Equal(got, tc.want) || !reflect.DeepEqual(s.Keys[0], phone) || s.waitsFor(waitDeviceKey) {
				t.Errorf("the keys are %v, the first being %+v, and the state waits for %v; want %v, the other device's key unchanged, and a device key", got, s.Keys[0], s.SetupWaits(), tc.want)
			}
		})
	}
}
