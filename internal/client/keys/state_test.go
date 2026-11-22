package keys

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

func TestSetupWaitsListsWhatOwnerSetupLacksInFixedOrder(t *testing.T) {
	mac := Key{Label: "mac", Kind: "se"}
	backup := Key{Label: backupLabel, Kind: "sk"}
	all := []string{waitDeviceKey, waitAccount, waitBackup}
	tests := []struct {
		name  string
		state State
		want  []string
	}{
		{"a new device", State{}, all},
		{"a device key", State{Keys: []Key{mac}}, []string{waitAccount, waitBackup}},
		{"another device's key is not the device key", State{Keys: []Key{{Label: "phone", Kind: kindDevice}}}, all},
		{"the backup is not the device key", State{Keys: []Key{backup}}, []string{waitDeviceKey, waitAccount}},
		{"both keys and an account", State{Keys: []Key{mac, backup}, Tenant: accountTenant}, []string{}},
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
