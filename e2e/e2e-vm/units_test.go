package e2evm

import (
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/internal/vm"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	applyService = "tlmaccess-apply.service"
	applyPath    = "tlmaccess-apply.path"
	applyTimer   = "tlmaccess-apply.timer"
	unitDir      = "/etc/systemd/system"

	// holdFile keeps apply's service from starting while it exists, through the condition that holdDropIn adds to the unit.
	// The drop-in is in /run so that the files install-units wrote stay the only ones in unitDir.
	holdFile   = "/run/tlmaccess-apply-held"
	holdDropIn = "/run/systemd/system/" + applyService + ".d/held.conf"
	holdUnit   = "[Unit]\nConditionPathExists=!" + holdFile + "\n"

	pastBootPoint = 70 * time.Second
	timerWait     = 90 * time.Second
)

func TestE2eVMTheUnitsThatInstallUnitsWroteRunAsDesignedUnderPID1(t *testing.T) {
	citier.Require(t)
	g := startGuest(t)
	waitPastTheBootPoint(t, g)
	step(t, "hold apply's service", func(ctx context.Context) error {
		return g.Put(ctx, lab.File{Path: holdDropIn, Data: []byte(holdUnit), Mode: 0o644}, lab.File{Path: holdFile, Mode: 0o644})
	})
	h := installBuild(t, g)

	rows := []struct {
		name string
		run  func(*testing.T)
	}{
		{"the timer starts apply when the service never ran", func(t *testing.T) { timerStartsAServiceThatNeverRan(t, g) }},
		{"the units pass systemd-analyze verify", func(t *testing.T) { unitsPassVerify(t, g) }},
		{"a run that PID 1 started applies with kernel network denial in force", func(t *testing.T) { runDeniesTheNetwork(t, g, h) }},
	}
	for _, r := range rows {
		if !t.Run(r.name, r.run) {
			t.Fatalf("stopping after %q, because the rows after it need what it checks", r.name)
		}
	}
}

func waitPastTheBootPoint(t *testing.T, g *vm.Guest) {
	t.Helper()
	uptime := guestOutput(t, g, "cat", "/proc/uptime")
	field, _, _ := strings.Cut(uptime, " ")
	up, err := strconv.ParseFloat(field, 64)
	if err != nil {
		t.Fatalf("the guest's /proc/uptime is %q: %v", uptime, err)
	}
	if wait := pastBootPoint - time.Duration(up*float64(time.Second)); wait > 0 {
		time.Sleep(wait)
	}
}

func timerStartsAServiceThatNeverRan(t *testing.T, g *vm.Guest) {
	if ran := guestOutput(t, g, "systemctl", "show", "--property=InactiveExitTimestampMonotonic", "--value", applyService); ran != "0" {
		t.Fatalf("control: the service ran at %s µs after boot while it was held, so this row would show nothing", ran)
	}
	if fired := guestOutput(t, g, "systemctl", "show", "--property=LastTriggerUSecMonotonic", "--value", applyTimer); fired == "0" {
		t.Fatal("control: the timer has not fired its OnBootSec, so this row would show nothing")
	}
	guestOutput(t, g, "systemctl", "stop", applyPath)
	guestOutput(t, g, "systemctl", "restart", applyTimer)
	guestOutput(t, g, "rm", "-f", "--", holdFile)
	restarted := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), timerWait)
	defer cancel()
	for {
		res, err := g.Exec(ctx, lab.Cmd{Argv: []string{"systemctl", "show", "--property=InactiveExitTimestampMonotonic", "--value", applyService}})
		if err == nil && res.Exit == 0 && strings.TrimSpace(string(res.Stdout)) != "0" {
			t.Logf("the timer started the service %s after its restart", time.Since(restarted).Round(time.Second))
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("the timer did not start the service within %s of its restart, with the service never run: %s %v", timerWait, res.Combined(), err)
		}
		time.Sleep(2 * time.Second)
	}
	guestOutput(t, g, "rm", "-f", "--", holdDropIn)
	guestOutput(t, g, "systemctl", "daemon-reload")
	guestOutput(t, g, "systemctl", "start", applyPath)
}

func unitsPassVerify(t *testing.T, g *vm.Guest) {
	units, err := fs.ReadDir(packaging.Units(), ".")
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"systemd-analyze", "verify", "--man=no"}
	for _, u := range units {
		argv = append(argv, unitDir+"/"+u.Name())
	}
	step(t, strings.Join(argv, " "), func(ctx context.Context) error {
		res, err := g.Exec(ctx, lab.Cmd{Argv: argv})
		if err != nil {
			return err
		}
		var ours []string
		for _, line := range strings.Split(res.Combined(), "\n") {
			if strings.Contains(line, "tlmaccess-") {
				ours = append(ours, line)
			}
		}
		if res.Exit != 0 || len(ours) != 0 {
			return fmt.Errorf("exited %d with %d lines about the units:\n%s", res.Exit, len(ours), res.Combined())
		}
		return nil
	})
}

func runDeniesTheNetwork(t *testing.T, g *vm.Guest, h drive.Host) {
	server := serverName()
	admin := signer(t)
	anchor, err := fixture.Anchor(server, admin.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := fixture.Grants(server, admin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	step(t, "enrol", func(ctx context.Context) error { return h.Enrol(ctx, anchor) })
	var build string
	step(t, "build ID", func(ctx context.Context) error {
		var err error
		build, err = h.Build(ctx)
		return err
	})
	entry, err := fixture.InboxEntry(build, doc)
	if err != nil {
		t.Fatal(err)
	}
	step(t, "deliver the first document", func(ctx context.Context) error { return h.Deliver(ctx, "grants-1", entry) })
	step(t, "a run that PID 1 started applies the document with denial in force", func(ctx context.Context) error {
		for {
			err := startApply(ctx, g)
			if err == nil {
				var last hostreport.AppliedReport
				if last, err = h.LastApplied(ctx); err == nil {
					if last.Hash == doc.Hash {
						return drive.RequireDenialInForce(last)
					}
					err = fmt.Errorf("the newest applied report names the document %q, want %s", last.Hash, doc.Hash)
				}
			}
			if ctx.Err() != nil {
				return err
			}
			time.Sleep(2 * time.Second)
		}
	})
}

func startApply(ctx context.Context, g *vm.Guest) error {
	res, err := g.Exec(ctx, lab.Cmd{Argv: []string{"systemctl", "start", applyService}})
	if err == nil && res.Exit != 0 {
		err = fmt.Errorf("systemctl start %s exited %d:\n%s", applyService, res.Exit, res.Combined())
	}
	return err
}
