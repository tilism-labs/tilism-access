package cmdtab

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/loopback"
	"github.com/tilism-labs/tlmaccess/internal/client/signin"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

const signinOutput = "signin add PROVIDER --begin --json (cmd/tlmaccess/JSON.md)"

var signinAddJSONOnly = []string{"begin", "finish", signinCodeFlags.Stdin, signinCodeFlags.File}

// signinAddEntry, like the other `signin` commands, is InCall for its `--json` forms alone, which open no browser and
// read no terminal. Each handler refuses its terminal form in a call before it opens anything.
func signinAddEntry() Entry {
	return Entry{Name: "signin add", Sets: Owner, Args: "PROVIDER", Summary: "add a way to sign in to your account's Console: google, github, apple or passkey, signed by this device's key",
		Flags: []Flag{
			{Name: "begin", Kind: Bool, Help: "with --json, start the add for the Tilism Access app and print the address that it opens"},
			{Name: "finish", Kind: Bool, Help: "with --json, finish the add that the newest --begin started, with the code of the app's sign-in"},
			{Name: signinCodeFlags.Stdin, Kind: Bool, Help: "with --finish, outside a call into the app, read the code from the first line of stdin"},
			{Name: signinCodeFlags.File, Kind: String, Value: "PATH", Help: "with --finish, in a call into the app, read the code from the first line of the private file at the absolute PATH"},
		},
		Output: signinOutput, Example: "tlmaccess signin add github", InCall: true, Handler: signinAddHandler}
}

// signinAddHandler sends the screen and the questions to stderr, and the result to stdout.
func signinAddHandler(ctx context.Context, c *Call) error {
	if c.Has("json") {
		return signinAddJSON(ctx, c, signinFormsOf(ctx, c))
	}
	if err := c.signinInTerminal(ctx, "tlmaccess signin add PROVIDER --begin --json", signinAddJSONOnly...); err != nil {
		return err
	}
	if len(c.Args) != 1 {
		return &ExitError{ExitUsage, errors.New("signin add takes 1 provider: google, github, apple or passkey. Run tlmaccess help signin add for its form")}
	}
	err := signin.NewOwner(c.adminFor(), nil, loopback.OpenBrowser).Add(ctx, c.Args[0])
	if errors.Is(err, signin.ErrUnknownProvider) {
		return &ExitError{ExitUsage, err}
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(c.Stdout, "The coordination service added the sign-in method to your account. A Google, GitHub or Apple sign-in works only while signing in with them is on, which tlmaccess status shows.")
	return err
}

func signinRemoveEntry() Entry {
	return Entry{Name: "signin remove", Sets: Owner, Summary: "remove a way to sign in to your account's Console, signed by this device's key",
		Flags: []Flag{
			{Name: "method", Kind: Int, Value: "N", Help: "remove method N of the list that the command shows, with no question of which"},
			{Name: "method-id", Kind: String, Value: "ID", Help: "with --json, remove the method whose id tlmaccess status --json lists as ID"},
		},
		Output: signinOutput, Example: "tlmaccess signin remove --method 2", InCall: true, Handler: signinRemoveHandler}
}

func signinProvidersEntry() Entry {
	return Entry{Name: "signin providers", Sets: Owner, Args: "off|on", Summary: "turn signing in with Google, GitHub and Apple off or on for your account, signed by this device's key",
		Output: signinOutput, Example: "tlmaccess signin providers off", InCall: true, Handler: signinProvidersHandler}
}

// signinRemoveHandler treats a number that the account's list doesn't hold as a usage error, before anything is signed.
func signinRemoveHandler(ctx context.Context, c *Call) error {
	if c.Has("json") {
		return signinRemoveJSON(ctx, c, signinFormsOf(ctx, c))
	}
	if err := c.signinInTerminal(ctx, "tlmaccess signin remove --method-id ID --json", "method-id"); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("signin remove takes no arguments. Run tlmaccess help signin remove for its form")}
	}
	n := c.Int("method")
	if c.Has("method") && n < 1 {
		return &ExitError{ExitUsage, errors.New("--method takes the number of a method of the list, from 1")}
	}
	err := signin.NewOwner(c.adminFor(), nil, loopback.OpenBrowser).Remove(ctx, n)
	if errors.Is(err, signin.ErrNoSuchMethod) {
		return &ExitError{ExitUsage, err}
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(c.Stdout, "The coordination service removed the sign-in method from your account.")
	return err
}

func signinProvidersHandler(ctx context.Context, c *Call) error {
	if len(c.Args) != 1 || c.Args[0] != "off" && c.Args[0] != "on" {
		return &ExitError{ExitUsage, errors.New("signin providers takes off or on. Run tlmaccess help signin providers for its form")}
	}
	on := c.Args[0] == "on"
	if c.Has("json") {
		return signinProvidersJSON(ctx, c, signinFormsOf(ctx, c), on)
	}
	if err := c.signinInTerminal(ctx, "tlmaccess signin providers off|on --json"); err != nil {
		return err
	}
	if err := signin.NewOwner(c.adminFor(), nil, loopback.OpenBrowser).Toggle(ctx, on); err != nil {
		return err
	}
	_, err := fmt.Fprintf(c.Stdout, "Signing in with Google, GitHub and Apple is %s for your account.\n", c.Args[0])
	return err
}

// signinInTerminal refuses, before it opens anything, a terminal form in a call into the app and the flags jsonOnly without
// --json. Either is exit 2.
func (c *Call) signinInTerminal(ctx context.Context, form string, jsonOnly ...string) error {
	if signer.InProcess(ctx) {
		return &ExitError{ExitUsage, fmt.Errorf("a call into the app runs only %s, because this form opens the browser and asks on the terminal", form)}
	}
	for _, name := range jsonOnly {
		if c.Has(name) {
			return &ExitError{ExitUsage, fmt.Errorf("--%s comes only with --json", name)}
		}
	}
	return nil
}
