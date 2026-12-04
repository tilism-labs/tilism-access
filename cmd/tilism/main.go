// Command tilism: Tilism Access: the owner and agent command line, also installed as tlm. The command table lives in
// internal/client/cmdtab, so this package only wires the process to it.
package main

import (
	"context"
	"io"
	"os"
	"os/user"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/agentdir"
	"github.com/tilism-labs/tilism-access/internal/client/cmdtab"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/tty"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

// run is the whole program and returns its exit code. It never looks at how the binary was invoked, so tilism and tlm
// behave alike, and only main calls os.Exit, because the Mac app calls run through TilismRun inside its own process.
func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	m := machine.New(getenv)
	m.Terminal, m.StdoutTerminal = isTerminal(stdin), isTerminal(stdout)
	m.ReadSecret = signer.PromptPassphrase
	m.SignUpNet = coordinator.SignUpNet(loopback.OpenBrowser)
	admin := newAdmin(getenv, m.Terminal, stdin, stdout, stderr)
	m.Setups[machine.Owner] = admin.OwnerSetup
	m.Recover = publish.Publisher{Admin: admin, Life: publish.DefaultLife}.Recover
	m.RecoverApp = publish.Publisher{Admin: admin, Life: publish.DefaultLife}.RecoverApp
	m.DeviceJoin = publish.Publisher{Admin: admin, Life: publish.DefaultLife}.JoinDevice
	m.SigninJoin = publish.Publisher{Admin: admin, Life: publish.DefaultLife}.SigninJoin
	m.Setups[machine.Agent] = agentdir.Setup{Admin: admin}.Run
	m.IsAgentToken = agentdir.IsAgentToken
	m.IsDeviceToken = isDeviceToken
	// A mode file that can't be used counts as no stored mode, so help ignores the error. A call into the app reads no state
	// before Dispatch has refused a path that it would resolve against the app's working directory, so it reads none.
	var stored machine.Stored
	if !signer.InProcess(ctx) {
		stored, _ = m.Stored()
	}
	env := cmdtab.Env{Modes: helpSet(stored), Machine: m, Admin: admin, Stdin: stdin, Stdout: stdout, Stderr: stderr, Terminal: m.Terminal}
	return cmdtab.Dispatch(ctx, cmdtab.Commands(), env, args)
}

// deviceTokenFamily starts the first word of every device token of every version of its format, which is
// [join.DecodeDeviceToken]'s family.
const deviceTokenFamily = "tlmaccess-device-"

// isDeviceToken routes `tilism init --token` to the device join by the token's first word. It decodes nothing, so that a
// malformed device token or one of another version reaches the join, which refuses it by name, and not init, which would say it
// can't tell the token's mode.
func isDeviceToken(text string) bool {
	words := strings.Fields(text)
	return len(words) > 0 && strings.HasPrefix(words[0], deviceTokenFamily)
}

func helpSet(stored machine.Stored) cmdtab.Set {
	var set cmdtab.Set
	for mode := range stored {
		switch mode {
		case machine.Owner:
			set |= cmdtab.Owner
		case machine.Agent:
			set |= cmdtab.Agent
		case machine.Server:
			set |= cmdtab.Server
		}
	}
	return set
}

func newAdmin(getenv func(string) string, terminal bool, stdin io.Reader, stdout, stderr io.Writer) keys.Admin {
	admin := keys.New(getenv)
	admin.Terminal, admin.In, admin.Out, admin.Err = terminal, stdin, stdout, stderr
	admin.StderrTerminal = isTerminal(stderr)
	admin.SSHHome = passwdHome
	return admin
}

// passwdHome is the home directory that the password database gives the user, which is where ssh reads ~/.ssh/config.
func passwdHome() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// isTerminal reports whether s is a terminal. The Mac app may replace a stream with a reader or writer of its own, and
// only a file can be a terminal.
func isTerminal(s any) bool {
	f, ok := s.(*os.File)
	return ok && tty.IsTerminal(f)
}
