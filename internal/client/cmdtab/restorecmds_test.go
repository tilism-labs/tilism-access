package cmdtab

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

func TestRestoreDismissHoldsItsFormsAndRecordsOnThisDeviceAtItsHead(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		noHead bool
		code   int
		says   string
		want   []keys.Dismissal
	}{
		{"a device", []string{"restore", "dismiss", "devices", "ipad"}, false, ExitDone, "Dismissed devices ipad", []keys.Dismissal{{ID: "devices", Name: "ipad", Version: 5}}},
		{"the CA, which has no name", []string{"restore", "dismiss", "ca"}, false, ExitDone, "Dismissed ca", []keys.Dismissal{{ID: "ca", Version: 5}}},
		{"an id that is no item's", []string{"restore", "dismiss", "phones", "ipad"}, false, ExitUsage, "no id of the checklist", nil},
		{"a name for the CA", []string{"restore", "dismiss", "ca", "x"}, false, ExitUsage, "has no name", nil},
		{"no name for a device", []string{"restore", "dismiss", "devices"}, false, ExitUsage, "names 1 thing", nil},
		{"a name that is no label", []string{"restore", "dismiss", "devices", "IPad"}, false, ExitUsage, "no devices name", nil},
		{"no id", []string{"restore", "dismiss"}, false, ExitUsage, "restore dismiss takes", nil},
		{"3 arguments", []string{"restore", "dismiss", "devices", "ipad", "pad"}, false, ExitUsage, "restore dismiss takes", nil},
		{"a flag that it has no use for", []string{"restore", "dismiss", "devices", "ipad", "--json"}, false, ExitUsage, "json", nil},
		{"a device that holds no head", []string{"restore", "dismiss", "devices", "ipad"}, true, ExitFailed, "holds no policy yet", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := statusCall(t, nil, nil, nil)
			paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
			if err != nil {
				t.Fatal(err)
			}
			state := keys.State{Keys: []keys.Key{{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}}}
			if !tc.noHead {
				state.Head = &keys.Head{Version: 5, Hash: headHash, Threshold: 1}
			}
			if err := keys.Save(paths.Owner, state); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: c.Admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			for range 2 {
				if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.says) {
					t.Fatalf("%q = %d with stdout %q and stderr %q, want %d and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.says)
				}
				got, err := keys.Load(paths.Owner)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(got.Dismissed, tc.want) {
					t.Errorf("%q recorded %+v, want %+v", tc.args, got.Dismissed, tc.want)
				}
			}
		})
	}
}
