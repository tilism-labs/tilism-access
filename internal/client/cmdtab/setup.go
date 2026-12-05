package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// The handlers of init and mode are adapters: a refusal of the command line gets the exit code 2.

func (c *Call) machineFor() machine.Machine {
	m := c.Machine
	m.State, m.AgentDir, m.In, m.Out = c.State, c.AgentDir, c.Stdin, c.Stdout
	return m
}

// refusal gives a usage error of the machine package exit 2, and a setup that is waiting for the person exit 3 with
// nothing more printed. The no-terminal text already starts with the program's name, so it is printed as it is and not
// behind "tilism: ".
func (c *Call) refusal(err error) error {
	switch {
	case errors.Is(err, machine.ErrSetupWaiting):
		return &ExitError{Code: ExitLook}
	case errors.Is(err, machine.ErrNoTerminal):
		say(c.Stderr, "%v\n", err)
		return &ExitError{Code: ExitUsage}
	case errors.Is(err, machine.ErrUsage):
		return &ExitError{Code: ExitUsage, Err: err}
	}
	return err
}

// In a call into the app, initHandler removes at the end of the run every passphrase file that the app wrote
// ([keys.DropPassphraseFiles]), because no end may leave them on disk beside the key file that they unlock.
func initHandler(ctx context.Context, c *Call) error {
	err := c.machineFor().Init(ctx, c.Raw)
	if signer.InProcess(ctx) {
		keys.DropPassphraseFiles(machine.PassphraseFileArgs(c.Raw))
	}
	return c.refusal(err)
}

func modeHandler(_ context.Context, c *Call) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("mode takes no arguments. Run tilism help mode to list its commands")}
	}
	return c.machineFor().Show()
}

func modeAddHandler(ctx context.Context, c *Call) error {
	mode, err := c.oneMode()
	if err != nil {
		return err
	}
	return c.refusal(c.machineFor().Add(ctx, mode))
}

func modeRemoveHandler(_ context.Context, c *Call) error {
	mode, err := c.oneMode()
	if err != nil {
		return err
	}
	return c.machineFor().Remove(mode)
}

func (c *Call) oneMode() (machine.Mode, error) {
	if len(c.Args) == 1 {
		if mode, ok := machine.ParseMode(c.Args[0]); ok {
			return mode, nil
		}
	}
	return "", &ExitError{ExitUsage, fmt.Errorf("%s needs 1 mode: owner, agent or server", c.Entry.Name)}
}
