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

// The exit codes: 0 for a clean stop or a finished one-shot mode, 1 for a failure, 2 for a wrong command line, and for
// root-mode refusals that apply tells apart 3 (TPM custody with no usable TPM), 4 (not Linux with systemd and this binary and
// its unit), 5 (tlmaccess-ca not a service account), 6 (not the pair the server reported, or a TPM key file its chip refuses)
// and 7 (a usable TPM failed to make the CA key). Serving exits 8 ([cahost.ExitNoFirstHead]) for a seed that no served head
// passes yet, which the unit does not restart on. --installed exits 0 where a CA runs and [cahost.ExitNotInstalled] where
// none does, saying nothing on stderr.
const (
	exitFailed    = 1
	exitUsage     = 2
	exitNoTPM     = 3
	exitPlatform  = 4
	exitUserTaken = 5
	exitKeyLost   = cahost.ExitKeyLost
	exitTPMKeygen = 7
	exitNoHead    = cahost.ExitNoFirstHead
)

var errNotRoot = errors.New("--keygen, --start, --stop, --uninstall and --installed run as root")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], streams{os.Stdin, os.Stdout, os.Stderr}, machineActions(os.Geteuid()))
	stop()
	os.Exit(code)
}

// machineActions are the modes of the binary for a process of the user euid. Each root mode refuses any other user before it
// reads anything ([errNotRoot]).
func machineActions(euid int) actions {
	asRoot := func(fn func() error) error {
		if euid != 0 {
			return errNotRoot
		}
		return fn()
	}
	return actions{
		serve:  serve,
		initCA: initialise,
		keys:   makeKeys,
		keygen: func(ctx context.Context, stdout io.Writer) error {
			return asRoot(func() error { return keygen(ctx, stdout) })
		},
		start: func(ctx context.Context, stdin io.Reader) error {
			return asRoot(func() error { return start(ctx, stdin) })
		},
		stop: func(ctx context.Context) error {
			return asRoot(func() error { return cahost.Stop(ctx, cahost.Target{}) })
		},
		uninstall: func(ctx context.Context, held cahost.ApplyLock) error {
			return asRoot(func() error { return cahost.Uninstall(ctx, cahost.Target{}, held) })
		},
		installed: func() (found bool, err error) {
			err = asRoot(func() (inner error) { found, inner = cahost.Installed(cahost.Target{}); return inner })
			return found, err
		},
	}
}

type streams struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// actions are what the modes of the binary do, so that a test sees the exit code that each of their results gets. initCA and
// keys run as the CA user and the rest as root, each of which refuses anyone else before it reads anything.
type actions struct {
	serve     func(ctx context.Context, path string, log *slog.Logger) error
	initCA    func(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error
	keys      func(ctx context.Context, stdin io.Reader, stdout io.Writer) error
	keygen    func(ctx context.Context, stdout io.Writer) error
	start     func(ctx context.Context, stdin io.Reader) error
	stop      func(ctx context.Context) error
	uninstall func(ctx context.Context, held cahost.ApplyLock) error
	installed func() (bool, error)
}

func serve(ctx context.Context, path string, log *slog.Logger) error {
	cfg, err := cacmd.LoadConfig(path, os.Geteuid())
	if err != nil {
		return err
	}
	return cacmd.Run(ctx, cfg, log, cacmd.Options{Chip: tpmkey.Hardware{}})
}

// initialise is --init: it reads the seed of the anchor from stdin, gives the CA's state it when it holds no record, and
// prints the 2 public key lines to stdout, and nothing else.
func initialise(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error {
	cfg, err := cacmd.LoadConfig(path, os.Geteuid())
	if err != nil {
		return err
	}
	seed, err := cacmd.ReadSeed(stdin)
	if err != nil {
		return err
	}
	keys, err := cacmd.Init(ctx, cfg, seed, cacmd.Options{Chip: tpmkey.Hardware{}})
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, keys.String())
	return err
}

// makeKeys is --keys: it reads the key files from stdin, makes each key that is not there, and prints the 2 public key lines
// to stdout, and nothing else.
func makeKeys(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	files, err := cacmd.ReadKeyFiles(stdin)
	if err != nil {
		return err
	}
	keys, err := cacmd.MakeKeys(ctx, files, cacmd.Options{Chip: tpmkey.Hardware{}})
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, keys.String())
	return err
}

// keygen is --keygen, which apply runs as root: it makes this machine's routine CA key pair when it holds none, and prints
// the pair as 1 JSON line ([cahost.Pair]).
func keygen(ctx context.Context, stdout io.Writer) error {
	k, err := cahost.Keygen(ctx, cahost.Target{})
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(cahost.PairOf(k))
}

// start is --start, which apply runs as root: it reads the [cahost.Spec] as JSON from stdin and runs the CA.
func start(ctx context.Context, stdin io.Reader) error {
	spec, err := cahost.ReadSpec(stdin)
	if err != nil {
		return err
	}
	return cahost.Start(ctx, spec)
}

func exitCode(err error) int {
	for _, r := range []struct {
		err  error
		code int
	}{
		{cahost.ErrNoTPM, exitNoTPM}, {cahost.ErrPlatform, exitPlatform}, {cahost.ErrUserTaken, exitUserTaken},
		{cahost.ErrKeyLost, exitKeyLost}, {tpmkey.ErrLoad, exitKeyLost}, {cahost.ErrTPMKeygen, exitTPMKeygen},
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

type modes struct {
	init, keys, keygen, start, stop, uninstall, installed *bool
	applyHoldsLock                                        *bool
}

func (m modes) count() int {
	n := 0
	for _, b := range []*bool{m.init, m.keys, m.keygen, m.start, m.stop, m.uninstall, m.installed} {
		if *b {
			n++
		}
	}
	return n
}

func (m modes) onMachine() bool {
	return *m.keygen || *m.start || *m.stop || *m.uninstall || *m.installed
}

// run parses args and runs the mode that they name. Serving says why the CA stops on 1 structured line of stderr, after
// the line that names the build, and a one-shot mode says nothing on stderr when it works and 1 line when it fails.
func run(ctx context.Context, args []string, std streams, act actions) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(std.stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(std.stderr, "%s\n\nUsage: %s --config PATH\n       %s --init --config PATH < SEED.json\n"+
			"       %s --keys < KEYFILES.json\n       %s --keygen\n       %s --start < SPEC.json\n"+
			"       %s --stop\n       %s --uninstall [--apply-holds-lock]\n       %s --installed\n       %s --version\n\n",
			description, name, name, name, name, name, name, name, name, name)
		fs.PrintDefaults()
	}
	config := fs.String("config", "", "the JSON config file of the CA")
	m := modes{
		init:           fs.Bool("init", false, "as the CA user, give the CA's state the seed of its anchor that stdin holds as JSON when it has no record, and print the 2 public key lines"),
		keys:           fs.Bool("keys", false, "as the CA user, make the keys of the key files that stdin holds as JSON that are not there, and print the 2 public key lines"),
		keygen:         fs.Bool("keygen", false, "as root, make this machine's routine CA key pair when it holds none, and print it as JSON"),
		start:          fs.Bool("start", false, "as root, run the routine CA of the JSON spec on stdin with the pair that this machine holds"),
		stop:           fs.Bool("stop", false, "as root, stop the routine CA and keep its key pair"),
		uninstall:      fs.Bool("uninstall", false, "as root, remove the routine CA and its key pair from this machine"),
		installed:      fs.Bool("installed", false, "as root, exit 0 when a routine CA runs on this machine, 3 when none does, and 1 on an error"),
		applyHoldsLock: fs.Bool("apply-holds-lock", false, "with --uninstall, take no lock, because tlmaccess-apply runs the uninstall while it holds its state lock"),
	}
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	noConfig := m.onMachine() || *m.keys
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
	case m.count() > 1:
		return usage("--init, --keys, --keygen, --start, --stop, --uninstall and --installed are 7 modes, and a command line has 1")
	case *m.applyHoldsLock && !*m.uninstall:
		return usage("--apply-holds-lock is for --uninstall")
	case noConfig && *config != "":
		return usage("--config is for serving and --init, and the other modes use the layout of the machine")
	case !noConfig && *config == "":
		return usage("--config PATH is required")
	case !noConfig && !filepath.IsAbs(*config):
		// The working directory must never decide which file the CA trusts as its config.
		_, _ = fmt.Fprintf(std.stderr, "%s: --config %q is not an absolute path\n", name, *config)
		return exitFailed
	}
	if m.count() == 1 {
		return oneShot(ctx, m, *config, std, act)
	}
	log := slog.New(slog.NewJSONHandler(std.stderr, nil))
	log.Info(name+" starts", slog.String("build", version.BuildID()))
	if err := act.serve(ctx, *config, log); err != nil {
		log.Error(name+" stops", slog.String("error", err.Error()))
		if errors.Is(err, cacmd.ErrNoFirstHead) {
			return exitNoHead
		}
		return exitFailed
	}
	return 0
}

func oneShot(ctx context.Context, m modes, config string, std streams, act actions) int {
	var err error
	codeOf := exitCode
	switch {
	case *m.init:
		err = act.initCA(ctx, config, std.stdin, std.stdout)
	case *m.keys:
		err = act.keys(ctx, std.stdin, std.stdout)
	case *m.keygen:
		err = act.keygen(ctx, std.stdout)
	case *m.start:
		err = act.start(ctx, std.stdin)
	case *m.stop:
		err = act.stop(ctx)
	case *m.installed:
		// An error here is always 1, never an exit code of exitCode's table, so that 3 is only ever "no CA here"
		// (cahost.ExitNotInstalled), even for an error that is [cahost.ErrNoTPM].
		codeOf = func(error) int { return exitFailed }
		var found bool
		if found, err = act.installed(); err == nil && !found {
			return cahost.ExitNotInstalled
		}
	default:
		err = act.uninstall(ctx, cahost.ApplyLock(*m.applyHoldsLock))
	}
	if err != nil {
		_, _ = fmt.Fprintf(std.stderr, "%s: %s\n", name, oneLine(err))
		return codeOf(err)
	}
	return 0
}
