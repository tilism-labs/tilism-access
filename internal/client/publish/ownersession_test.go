package publish

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
)

type ownerCommand struct {
	name   string
	world  func(t *testing.T) *addWorld
	marker string
	script func(t *testing.T, a *addWorld)
	run    func(t *testing.T, a *addWorld) error
}

func ownerCommands() []ownerCommand {
	return []ownerCommand{
		{name: "ca host", world: addedWorld, marker: caMarker,
			script: func(t *testing.T, a *addWorld) {
				_, _, reply := newCAKeys(t, cacmd.CustodyTPM)
				a.host.ScriptContaining(caMarker, reply)
			},
			run: func(t *testing.T, a *addWorld) error { return a.hostCA(t, a.caArgs(t)) }},
		{name: "ca uninstall", world: addedWorld, marker: uninstallMarker,
			script: func(_ *testing.T, a *addWorld) { a.host.ScriptContaining(uninstallMarker, enroltest.Reply{}) },
			run:    func(t *testing.T, a *addWorld) error { return a.uninstallCA(t, a.uninstallArgs(t, true)) }},
		{name: "host remove", world: func(t *testing.T) *addWorld { return newRemoveWorld(t, false) }, marker: rollbackMarker,
			script: func(_ *testing.T, a *addWorld) { a.host.ScriptContaining(rollbackMarker, cmpReply(enroltest.Reply{})) },
			run:    func(t *testing.T, a *addWorld) error { return a.remove(t, false) }},
	}
}

func TestOwnerCommandsLogInToAnAppliedServerWithTheOwnerCertificate(t *testing.T) {
	t.Parallel()
	for _, c := range ownerCommands() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := c.world(t)
			c.script(t, a)
			a.host.TakeOnlyCertificatesFrom(a.ca)
			if err := c.run(t, a); err != nil {
				t.Fatalf("%s: %v\n%s", c.name, err, a.out)
			}
			if got := len(a.commandsWith(c.marker)); got != 1 {
				t.Errorf("the host was asked for the command of %s %d times, want 1", c.name, got)
			}
		})
	}
}

func TestOwnerCommandsRefuseAServerThatTheOwnersSessionCannotReach(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, a *addWorld)
		conns   int
		wantErr error
		want    string
	}{
		{name: "a server that the owner's ssh config has no block for", wantErr: enrol.ErrNoOwnerBlock, want: "hops.json",
			prepare: func(t *testing.T, a *addWorld) {
				text := `{"version":1,"hops":{"web1":["ghost"]}}`
				if err := os.WriteFile(filepath.Join(a.paths.Owner, sshconfig.HopsFile), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a server that presents another key than the pinned one", conns: 1, want: "ssh failed",
			prepare: func(t *testing.T, a *addWorld) {
				store := a.hostStore(t)
				record := store["web1"]
				record.Key = keyLineOf(t)
				store["web1"] = record
				a.saveStore(t, store)
			}},
		{name: "a server that has not applied its first grants document", conns: 1, want: "Run tilism status",
			prepare: func(_ *testing.T, a *addWorld) { a.host.AcceptCertificatesFrom(nil) }},
	}
	for _, c := range ownerCommands() {
		for _, tc := range tests {
			t.Run(c.name+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				a := c.world(t)
				c.script(t, a)
				tc.prepare(t, a)
				seen := len(a.host.Seen())
				err := c.run(t, a)
				switch {
				case err == nil:
					t.Fatalf("%s succeeded\n%s", c.name, a.out)
				case tc.wantErr != nil && !errors.Is(err, tc.wantErr), !strings.Contains(err.Error(), tc.want):
					t.Fatalf("%s = %v, want %v and text %q", c.name, err, tc.wantErr, tc.want)
				}
				if got := len(a.commandsWith(c.marker)); got != 0 {
					t.Errorf("the host was asked for the command of %s %d times, want none", c.name, got)
				}
				if got := len(a.host.Seen()) - seen; got != tc.conns {
					t.Errorf("the host saw %d connections, want %d", got, tc.conns)
				}
			})
		}
	}
}
