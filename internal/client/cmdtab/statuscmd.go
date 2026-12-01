package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const agentSectionNotBuilt = "The agent section of status is not built yet."

// statusHandler prints this machine's mode, the half-finished setups that [machine.Mismatches] finds, and on a complete owner setup the
// servers that [publish.Publisher.Status] decides. Anything that needs a look, a mismatch included, is exit 3. On such a machine a HOST
// that is no host name is exit 2, and Status runs before anything is printed.
func statusHandler(ctx context.Context, c *Call) error { return statusWith(ctx, c, ownerStatus) }

// statusWith is [statusHandler] with the owner section's source given, so that a test needs no coordination service or
// signed head.
func statusWith(ctx context.Context, c *Call, readOwner func(context.Context, *Call) (publish.Status, error)) error {
	m := c.machineFor()
	paths, err := localstate.Resolve(m.Getenv, m.State, m.AgentDir)
	if err != nil {
		return err
	}
	stored, storedErr := m.Stored()
	in := machine.Inputs{
		Paths: paths, Stored: stored, StoredErr: storedErr,
		OwnerAccount: keys.AccountPresence(paths.Owner), OwnerBackup: keys.BackupPresence(paths.Owner),
	}
	var owner publish.Status
	ownerShown := stored[machine.Owner] == machine.Done && in.OwnerAccount == machine.Present && in.OwnerBackup == machine.Present
	if c.Has("json") {
		if storedErr != nil {
			return storedErr
		}
		return c.statusJSON(ctx, paths, ownerShown, statusRecoveryOf(paths, stored), readOwner)
	}
	if ownerShown {
		if owner, err = c.readOwner(ctx, readOwner); err != nil {
			return err
		}
	}
	if storedErr == nil {
		if err := m.Show(); err != nil {
			return err
		}
	}
	mismatches := machine.Mismatches(in)
	for _, line := range mismatches {
		say(c.Stdout, "%s\n", line)
	}
	if _, agent := stored[machine.Agent]; agent {
		say(c.Stdout, "%s\n", agentSectionNotBuilt)
	}
	if ownerShown {
		c.printOwner(owner)
	}
	if len(mismatches) > 0 || (ownerShown && !owner.Clean()) {
		return &ExitError{Code: ExitLook}
	}
	return nil
}

// readOwner turns a HOST that is no host name into a usage error, and a call that the service refused as a removed device's into
// [coordinator.ErrRemoved], so that both forms say the same line.
func (c *Call) readOwner(ctx context.Context, readOwner func(context.Context, *Call) (publish.Status, error)) (publish.Status, error) {
	owner, err := readOwner(ctx, c)
	var usage *publish.UsageError
	switch {
	case errors.As(err, &usage):
		return publish.Status{}, &ExitError{ExitUsage, err}
	case coordinator.Removed(err):
		return publish.Status{}, coordinator.ErrRemoved
	}
	return owner, err
}

func ownerStatus(ctx context.Context, c *Call) (publish.Status, error) {
	return publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.Status(ctx, statusAsk(c))
}

// statusAsk stops at a lapsed head with --json, because the document has no use for that head's servers, whose reports would
// be read and thrown away.
func statusAsk(c *Call) publish.StatusAsk {
	asJSON := c.Has("json")
	return publish.StatusAsk{Hosts: c.Args, StopAtLapse: asJSON, Kept: asJSON, Checklist: asJSON, Retired: asJSON}
}

// statusRecoveryOf reads the state alone and calls nothing, and a state that can't be read gives no recovery, because the
// document of a machine that is not set up promises to read nothing and must not fail for a file.
func statusRecoveryOf(paths localstate.Paths, stored machine.Stored) *statusRecovery {
	if stored[machine.Owner] != machine.Started {
		return nil
	}
	s, err := keys.Load(paths.Owner)
	if err != nil || s.RecoveryForm == "" {
		return nil
	}
	return &statusRecovery{Unfinished: true, Posted: s.RecoveryPosted(), Form: s.RecoveryForm}
}

// printOwner prints the owner section of status, whose information-only lines do not change the exit code
// ([publish.Status.Clean]). The owner journey of the end-to-end test reads its lines, so their words stay as they are.
func (c *Call) printOwner(s publish.Status) {
	for _, info := range s.Info {
		say(c.Stdout, "%s\n", info)
	}
	if s.Expired != "" {
		say(c.Stdout, "%s\n", s.Expired)
	}
	for _, note := range s.Notes {
		say(c.Stdout, "%s\n", note)
	}
	for _, l := range s.Servers {
		say(c.Stdout, "%s\n", serverText(l))
		for _, look := range l.Look {
			say(c.Stdout, "  %s: %s\n", l.Name, look)
		}
		for _, info := range l.Info {
			say(c.Stdout, "%s\n", enrol.InfoLine(l.Name, info))
		}
	}
}

func serverText(l publish.ServerLine) string {
	return fmt.Sprintf("%s: applied %s, expected %s, reported %s, pin %s", l.Name, l.Applied, l.Expected, l.Reported, l.Pin)
}
