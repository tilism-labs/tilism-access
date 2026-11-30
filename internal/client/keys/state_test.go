package keys

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func TestSetupWaitsListsWhatOwnerSetupLacksInFixedOrder(t *testing.T) {
	mac := Key{Label: "mac", Kind: "se"}
	recovery := []Key{{Label: recoveryLabels[0], Kind: kindRecovery}, {Label: recoveryLabels[1], Kind: kindRecovery}}
	all := []string{waitDeviceKey, waitAccount, waitBackup}
	tests := []struct {
		name  string
		state State
		want  []string
	}{
		{"a new device", State{}, all},
		{"a device key", State{Keys: []Key{mac}}, []string{waitAccount, waitBackup}},
		{"another device's key is not the device key", State{Keys: []Key{{Label: "phone", Kind: kindDevice}}}, all},
		{"the recovery keys are not the device key", State{Keys: recovery}, []string{waitDeviceKey, waitAccount}},
		{"1 recovery key is fewer than 2", State{Keys: []Key{mac, recovery[0]}, Tenant: accountTenant}, []string{waitBackup}},
		{"a key of another kind under a recovery key's label is no recovery key", State{Keys: []Key{mac, recovery[0], {Label: recoveryLabels[1], Kind: "sk"}}, Tenant: accountTenant}, []string{waitBackup}},
		{"a published device waits for no recovery key", State{Keys: []Key{mac}, Tenant: accountTenant, Published: true}, []string{}},
		{"the device key, the recovery keys and an account", State{Keys: append([]Key{mac}, recovery...), Tenant: accountTenant}, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.SetupWaits(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("SetupWaits = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestLoadReadsOneJSONValueAndNothingAfterIt(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantText string
	}{
		{"a state and a newline", "{\"version\":1}\n", ""},
		{"a second value after the state", "{\"version\":1}\n{\"version\":2}\n", "data follows the JSON value"},
		{"junk after the state", "{\"version\":1} x", "data follows the JSON value"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, localstate.StateFile), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir)
			switch {
			case tc.wantText == "" && err != nil:
				t.Errorf("Load = %v, want the state", err)
			case tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)):
				t.Errorf("Load = %v, want an error saying %q", err, tc.wantText)
			}
		})
	}
}

func recoveryIndex(dropsVersion, publishVersion int) string {
	h := func(c string) string { return `"sha256:` + strings.Repeat(c, 64) + `"` }
	return fmt.Sprintf(`{"version":1,"recovery":{"drops":{"version":%d,"hash":%s,"keylist":%s,"lines":%s,"signed":true},"publish":{"version":%d,"hash":%s,"keylist":%s}}}`,
		dropsVersion, h("a"), h("b"), h("e"), publishVersion, h("c"), h("d"))
}

func readHelperState(store, signerJSON string) string {
	return `{"version":1,"read_key":"` + keyLine(signertest.PublicKey()) + `","read_key_store":"` + store + `","read_key_signer":` + signerJSON + `}`
}

func TestLoadRefusesAStateThatThisTilismDoesNotRead(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantText string
	}{
		{"a head with a threshold", `{"version":1,"head":{"version":1,"hash":"sha256:00","threshold":1}}`, ""},
		{"a head with no threshold", `{"version":1,"head":{"version":1,"hash":"sha256:00"}}`, "a head with no threshold"},
		{"signed drops and a publish above them", recoveryIndex(3, 4), ""},
		{"a recovery publish at its drops' version", recoveryIndex(3, 3), "not above the signed drops"},
		{"drops at version 1", recoveryIndex(1, 4), "the version is 1"},
		{"a policy that is not named by a hash", strings.Replace(recoveryIndex(3, 4), strings.Repeat("a", 64), "zz", 1), "not named by a hash"},
		{"a grants server that is not a host name", strings.Replace(recoveryIndex(3, 4), `"signed":true`,
			`"grants":[{"server":"not a host","hash":"sha256:`+strings.Repeat("e", 64)+`"}],"signed":true`, 1), "not a host name"},
		{"a read key helper that is pinned", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h","--key","read"],"pub":"`+signertest.Pub()+`"}`), ""},
		{"a read key that is not the key the signer pins", strings.Replace(
			readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"pub":"`+signertest.Pub()+`"}`),
			keyLine(signertest.PublicKey()), keyLine(signertest.OtherPublicKey()), 1), "is not the key that its read key signer pins"},
		{"a pinned signer and no read key", `{"version":1,"read_key_store":"helper","read_key_signer":{"kind":"exec","cmd":["/usr/bin/h"],"pub":"` +
			signertest.Pub() + `"}}`, "and no read key"},
		{"the helper's store and no signer", `{"version":1,"read_key_store":"helper"}`, "no read key signer"},
		{"a signer and another store", readHelperState(appReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"pub":"`+signertest.Pub()+`"}`), "not a helper"},
		{"a signer that pins no key", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"]}`), "pins no key"},
		{"a signer that asks for presence", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["/usr/bin/h"],"presence":true,"pub":"`+signertest.Pub()+`"}`), "asks for presence"},
		{"the app's options-only config", readHelperState(helperReadKeyStore, `{"kind":"exec","cmd":["--key","read"],"pub":"`+signertest.Pub()+`"}`), "path of a program"},
		{"a signer that is no exec helper", readHelperState(helperReadKeyStore, `{"kind":"file","path":"/k","pub":"`+signertest.Pub()+`"}`), "is of kind"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, localstate.StateFile), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir)
			switch {
			case tc.wantText == "" && err != nil:
				t.Errorf("Load = %v, want the state", err)
			case tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)):
				t.Errorf("Load = %v, want %s", err, tc.wantText)
			}
		})
	}
}
