package t3

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/internal/vm"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

const (
	caUnit     = "tlmaccess-ca.service"
	caUnitFile = "/etc/systemd/system/" + caUnit
	caStandIn  = "[Service]\nExecStart=/bin/sleep infinity\n"
)

func guestOutput(t *testing.T, g *vm.Guest, argv ...string) string {
	t.Helper()
	var out string
	step(t, strings.Join(argv, " "), func(ctx context.Context) error {
		res, err := g.Exec(ctx, lab.Cmd{Argv: argv})
		if err == nil && res.Exit != 0 {
			err = fmt.Errorf("exited %d:\n%s", res.Exit, res.Combined())
		}
		out = strings.TrimSpace(string(res.Stdout))
		return err
	})
	return out
}

// An upgrade replaces the CA's binary, and a running CA keeps the old one, so install.sh restarts it. A CA that its owner
// stopped stays stopped.
func TestT3AnInstallRestartsACAThatRunsAndLeavesOneThatIsStopped(t *testing.T) {
	citier.Require(t)
	g := startGuest(t)
	installBuild(t, g)
	step(t, "put the CA's unit in the guest", func(ctx context.Context) error {
		return g.Put(ctx, lab.File{Path: caUnitFile, Data: []byte(caStandIn), Mode: 0o644})
	})
	guestOutput(t, g, "systemctl", "daemon-reload")
	mainPID := func() string { return guestOutput(t, g, "systemctl", "show", "--property=MainPID", "--value", caUnit) }

	guestOutput(t, g, "systemctl", "start", caUnit)
	before := mainPID()
	guestOutput(t, g, releaseDir+"/install.sh")
	if after := mainPID(); after == before || after == "0" {
		t.Errorf("the CA's main process is %s after install.sh, was %s, so the install did not restart it", after, before)
	}

	guestOutput(t, g, "systemctl", "stop", caUnit)
	guestOutput(t, g, releaseDir+"/install.sh")
	step(t, "the stopped CA stays stopped", func(ctx context.Context) error {
		res, err := g.Exec(ctx, lab.Cmd{Argv: []string{"systemctl", "is-active", "--quiet", caUnit}})
		if err == nil && res.Exit == 0 {
			err = fmt.Errorf("install.sh started a CA that was stopped")
		}
		return err
	})
}
