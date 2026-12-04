package cmdtab

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// checkHandler runs only the static tier, which --offline asks for, and --dismiss ROLE CMD runs no check. The exit code is 1
// for an error, which wins, then 3 for a warning that is not dismissed, and 0 otherwise.
func checkHandler(_ context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("check takes no arguments. Run tilism help check for its form")}
	}
	dismiss := c.Values("dismiss")
	if len(dismiss) == 0 && !c.Has("offline") {
		return errors.New("the preflight tier is not built yet. Run tilism check --offline for the static tier")
	}
	paths, state, err := c.adminFor().Owner()
	if err != nil {
		return err
	}
	file := filepath.Join(paths.Owner, policy.FileName)
	if v := c.Values("file"); len(v) == 1 {
		file = v[0]
	}
	sources, err := policy.OwnerSources(state)
	if err != nil {
		return err
	}
	if len(dismiss) == 2 {
		return dismissEscapes(c, paths, file, sources, dismiss[0], dismiss[1])
	}
	hidden, err := policy.LoadDismissals(paths.Owner)
	if err != nil {
		return err
	}
	found, err := policy.CheckFile(file, sources, nil, hidden)
	if err != nil {
		return err
	}
	failed, warned, dismissed := false, false, 0
	for _, f := range found {
		if f.Dismissed {
			dismissed++
			continue
		}
		say(c.Stdout, "%s\n", f)
		failed = failed || !f.Warning
		warned = warned || f.Warning
	}
	if dismissed > 0 {
		say(c.Stdout, "%d dismissed shell-escape warnings are hidden. They show again when their command or one of its servers changes.\n", dismissed)
	}
	if failed {
		return &ExitError{Code: ExitFailed}
	}
	say(c.Stdout, "%s has no errors. tilism publish also checks it against your published policy.\n", policy.FileName)
	if warned {
		return &ExitError{Code: ExitLook}
	}
	return nil
}

// publishHandler runs only its --json form ([publishJSON]) in a call into the app, because the terminal form asks a question.
// A change that waits for more admin keys is exit 4 and prints nothing more, because publish has told the owner what it waits
// for.
func publishHandler(ctx context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("publish takes no arguments. Run tilism help publish for its form")}
	}
	if err := machine.PhoneRecoveryFlagsRefusal(c.Has(publishRecoveryFlags[0]) || c.Has(publishRecoveryFlags[1]), signer.InProcess(ctx)); err != nil {
		return &ExitError{ExitUsage, err}
	}
	switch {
	case c.Has("json"):
		return publishJSON(ctx, c)
	case signer.InProcess(ctx):
		return &ExitError{ExitUsage, errors.New("publish asks you to confirm what it signs, which needs a terminal, and a call into the app has none. Run it with --json")}
	case c.Has("change"):
		return &ExitError{ExitUsage, errors.New("--change comes only with --json")}
	}
	life := publish.DefaultLife
	if v := c.Values("policy-life"); len(v) == 1 {
		var err error
		if life, err = publish.ParseLife(v[0]); err != nil {
			return &ExitError{ExitUsage, err}
		}
	}
	return waitingExit(publish.Publisher{Admin: c.adminFor(), Life: life, Republish: c.Has("republish"), DropRefused: c.Has("drop-refused-records")}.Publish(ctx))
}

// waitingExit is exit 4 with no message for a publish that kept a change ([publish.ErrChangeWaits]), and err as it is for
// any other outcome.
func waitingExit(err error) error {
	if errors.Is(err, publish.ErrChangeWaits) {
		return &ExitError{Code: ExitWaiting}
	}
	return err
}

// dismissEscapes hides the command's warning on each server whose grants document holds the role now, in this device's owner
// state. It changes no access, and the warning shows again on a server that gets the role later, and when the command
// changes.
func dismissEscapes(c *Call, paths localstate.Paths, file string, sources policy.Sources, role, command string) error {
	hidden, err := policy.Dismiss(paths, file, sources, role, command)
	if err != nil {
		return err
	}
	for _, words := range hidden {
		say(c.Stdout, "Hidden: %s. It shows again on a server that gets the role later, and if the command changes. Access is not affected.\n", words)
	}
	return nil
}
