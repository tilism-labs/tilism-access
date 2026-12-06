package cmdtab

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

func TestStatusJSONNamesAnUnfinishedRecoveryFromTheStateAlone(t *testing.T) {
	const prefix = `{"v":2,"set_up":false,"account":null,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":`
	const suffix = `,"removing":null,"restore":[],"retired":[],"sign_ins":null,"sign_in":null,"console":null,"sign_outs":null,"routine_ca":null,"stop":null}`
	tests := []struct {
		name  string
		mode  machine.State
		state func(s *keys.State)
		bad   bool
		want  string
	}{
		{"the app's recovery that posted records", "", func(s *keys.State) {
			s.RecoveryForm, s.RecoveryKept = keys.RecoveryFormApp, []keys.KeptRecord{{ID: headHash}}
		}, false, `{"unfinished":true,"posted":true,"form":"app"}`},
		{"the terminal's recovery that posted none", "", func(s *keys.State) { s.RecoveryForm = keys.RecoveryFormTerminal }, false, `{"unfinished":true,"posted":false,"form":"terminal"}`},
		{"an owner setup that no recovery started", "", func(*keys.State) {}, false, `null`},
		{"an owner mode that is not the started one", machine.NotJoined, func(s *keys.State) { s.RecoveryForm = keys.RecoveryFormApp }, false, `null`},
		{"a state that can't be read", "", func(*keys.State) {}, true, `null`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := statusCall(t, machine.Stored{machine.Owner: cmp.Or(tc.mode, machine.Started)}, &out, &out)
			c.flags = map[string][]string{"json": nil}
			c.Admin.Now = func() time.Time { return clockAt }
			paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
			if err != nil {
				t.Fatal(err)
			}
			s, err := keys.Load(paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			tc.state(&s)
			if err := keys.Save(paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			if tc.bad {
				if err := os.WriteFile(filepath.Join(paths.Owner, localstate.StateFile), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err = statusWith(t.Context(), c, nil)
			if want := compact(t, prefix+tc.want+suffix); exitCode(err, false) != ExitDone || out.String() != want {
				t.Errorf("status --json = %d (%v), stdout\n%s\nwant 0 and\n%s", exitCode(err, false), err, out.String(), want)
			}
		})
	}
}
