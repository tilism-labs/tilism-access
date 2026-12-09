package cmdtab

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func TestHostInstallCommandRefusesAnUnknownOSADeviceWithNoAccountAndOneWithNoStoredHead(t *testing.T) {
	for _, tt := range []struct {
		name     string
		tenant   string
		args     []string
		wantCode int
		want     string
	}{
		{"an OS with no hash tool of the command", "", []string{"--os", "openbsd"}, ExitUsage, "is for --os linux or --os freebsd"},
		{"a device with no account", "", []string{"--json"}, ExitFailed, keys.ErrNoAccount.Error()},
		{"an account whose device stored no verified head, which has no check to give", testAccount.Tenant, []string{"--json"}, ExitFailed,
			publish.ErrNoStoredHead.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			laptop := keys.Key{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}
			state := keys.State{Tenant: tt.tenant, Keys: []keys.Key{laptop}}
			if tt.tenant != "" {
				state.CoordinatorURL, state.CoordinatorPin = testAccount.URL, testAccount.Pin
			}
			if err := keys.Save(filepath.Join(dir, "tilism", "owner"), state); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			code := Dispatch(t.Context(), Commands(), env, append([]string{"host", "install-command"}, tt.args...))
			if code != tt.wantCode || out.Len() != 0 || !strings.Contains(errOut.String(), tt.want) {
				t.Errorf("host install-command exited %d with stdout %q and stderr %q, want %d, no stdout and %q", code, out.String(), errOut.String(), tt.wantCode, tt.want)
			}
		})
	}
}
