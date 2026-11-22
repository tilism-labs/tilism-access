// Command tlmaccess-ca is the routine CA service.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/version"
)

const (
	name        = "tlmaccess-ca"
	description = "tilism access: the routine CA service"
)

// The exit codes: 0 for a clean stop or a finished install or removal, 1 for a failure, 2 for a wrong command line, and for
// install refusals that the owner's tool tells apart 3 (TPM custody with no usable TPM), 4 (not Linux with systemd), 5
// (tlmaccess-ca not a service account) and 6 (a key gone). --installed exits 0 for a CA and [cahost.ExitNotInstalled] for
// none, saying nothing on stderr.
const (
	exitFailed    = 1
	exitUsage     = 2
	exitNoTPM     = 3
	exitPlatform  = 4
	exitUserTaken = 5
	exitKeyLost   = cahost.ExitKeyLost
)

var errNotRoot = errors.New("--install, --uninstall and --installed run as root")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	euid := os.Geteuid()
	code := run(ctx, os.Args[1:], streams{os.Stdin, os.Stdout, os.Stderr}, actions{
		serve:  serve,
		initCA: initialise,
		install: func(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
			return install(ctx, euid, stdin, stdout)
		},
		uninstall: func(ctx context.Context) error { return uninstall(ctx, euid) },
		installed: func() (bool, error) { return installed(euid) },
	})
	stop()
	os.Exit(code)
}

type streams struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// actions are what the modes of the binary do, so that a test sees the exit code that each of their results gets.
type actions struct {
	serve     func(ctx context.Context, path string, log *slog.Logger) error
	initCA    func(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error
	install   func(ctx context.Context, stdin io.Reader, stdout io.Writer) error
	uninstall func(ctx context.Context) error
	installed func() (bool, error)
}

func serve(ctx context.Context, path string, log *slog.Logger) error {
	cfg, err := cacmd.LoadConfig(path, os.Geteuid())
	if err != nil {
		return err
	}
	return cacmd.Run(ctx, cfg, log, cacmd.Options{Chip: tpmkey.Hardware{}})
}

// initialise is --init: it reads the owner's anchor from stdin, makes the keys that the config names and that are not
// there, and prints the 2 public key lines to stdout, and nothing else.
func initialise(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error {
	cfg, err := cacmd.LoadConfig(path, os.Geteuid())
	if err != nil {
		return err
	}
	anchor, err := cacmd.ReadAnchor(stdin)
	if err != nil {
		return err
	}
	keys, err := cacmd.Init(ctx, cfg, anchor, cacmd.Options{Chip: tpmkey.Hardware{}})
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, keys.String())
	return err
}

// install is --install, which the owner's tool runs as root over the server's ssh session: it reads the [cahost.Spec] as
// JSON from stdin, installs this machine as the routine CA, and prints the 2 public keys as 1 JSON line. Nothing is read
// from stdin before the check for root.
func install(ctx context.Context, euid int, stdin io.Reader, stdout io.Writer) error {
	if euid != 0 {
		return errNotRoot
	}
	spec, err := cahost.ReadSpec(stdin)
	if err != nil {
		return err
	}
	keys, err := cahost.Install(ctx, spec)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(keys)
}

func uninstall(ctx context.Context, euid int) error {
	if euid != 0 {
		return errNotRoot
	}
	return cahost.Uninstall(ctx, cahost.Target{})
}

// installed is --installed: whether any part of a CA's layout is on this machine, by the 1 rule that the owner's tool
// uses ([cahost.Installed]).
func installed(euid int) (bool, error) {
	if euid != 0 {
		return false, errNotRoot
	}
	return cahost.Installed(cahost.Target{})
}

func exitCode(err error) int {
	for _, r := range []struct {
		err  error
		code int
	}{
		{cahost.ErrNoTPM, exitNoTPM}, {cahost.ErrPlatform, exitPlatform}, {cahost.ErrUserTaken, exitUserTaken},
		{cahost.ErrKeyLost, exitKeyLost}, {tpmkey.ErrLoad, exitKeyLost},
	} {
		if errors.Is(err, r.err) {
			return r.code
		}
	}
	return exitFailed
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// run parses args and runs the mode that they name. Serving says why the CA stops on 1 structured line of stderr, after
// the line that names the build, and a one-shot mode says nothing on stderr when it works and 1 line when it fails.
func run(ctx context.Context, args []string, std streams, act actions) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(std.stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(std.stderr, "%s\n\nUsage: %s --config PATH\n       %s --init --config PATH < ANCHOR.json\n"+
			"       %s --install < SPEC.json\n       %s --uninstall\n       %s --installed\n       %s --version\n\n",
			description, name, name, name, name, name, name)
		fs.PrintDefaults()
	}
	config := fs.String("config", "", "the JSON config file of the CA")
	initMode := fs.Bool("init", false, "make the keys that are missing, write the anchor that stdin holds as JSON, and print the 2 public key lines")
	installMode := fs.Bool("install", false, "as root, install this machine as the routine CA from the JSON spec on stdin, and print its 2 public keys as JSON")
	uninstallMode := fs.Bool("uninstall", false, "as root, remove the routine CA from this machine")
	installedMode := fs.Bool("installed", false, "as root, exit 0 when this machine has any part of a routine CA, 3 when it has none, and 1 on an error")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	onMachine := *installMode || *uninstallMode || *installedMode
	oneShot := *initMode || onMachine
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(std.stderr, "%s: "+format+"\n", append([]any{name}, a...)...)
		return exitUsage
	}
	switch {
	case *showVersion:
		_, _ = fmt.Fprintln(std.stdout, name, version.String())
		return 0
	case fs.NArg() > 0:
		return usage("unexpected argument %q", fs.Arg(0))
	case boolCount(*initMode, *installMode, *uninstallMode, *installedMode) > 1:
		return usage("--init, --install, --uninstall and --installed are 4 modes, and a command line has 1")
	case onMachine && *config != "":
		return usage("--config is for serving and --init, and --install, --uninstall and --installed use the layout of the machine")
	case !onMachine && *config == "":
		return usage("--config PATH is required")
	case !onMachine && !filepath.IsAbs(*config):
		// The working directory must never decide which file the CA trusts as its config.
		_, _ = fmt.Fprintf(std.stderr, "%s: --config %q is not an absolute path\n", name, *config)
		return exitFailed
	}
	if oneShot {
		var err error
		codeOf := exitCode
		switch {
		case *initMode:
			err = act.initCA(ctx, *config, std.stdin, std.stdout)
		case *installMode:
			err = act.install(ctx, std.stdin, std.stdout)
		case *installedMode:
			// An error here is always 1, never an exit code of exitCode's table, so that 3 is only ever "no CA here"
			// (cahost.ExitNotInstalled), even for an error that is [cahost.ErrNoTPM].
			codeOf = func(error) int { return exitFailed }
			var found bool
			if found, err = act.installed(); err == nil && !found {
				return cahost.ExitNotInstalled
			}
		default:
			err = act.uninstall(ctx)
		}
		if err != nil {
			_, _ = fmt.Fprintf(std.stderr, "%s: %s\n", name, oneLine(err))
			return codeOf(err)
		}
		return 0
	}
	log := slog.New(slog.NewJSONHandler(std.stderr, nil))
	log.Info(name+" starts", slog.String("build", version.BuildID()))
	if err := act.serve(ctx, *config, log); err != nil {
		log.Error(name+" stops", slog.String("error", err.Error()))
		return exitFailed
	}
	return 0
}

func boolCount(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}
