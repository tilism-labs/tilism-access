package cmdtab

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	"github.com/tilism-labs/tilism-access/internal/client/loopback"
)

// consoleEntry is not InCall, because it opens the system's browser and listens on 127.0.0.1 for it, which a call into the
// app's process doesn't do.
func consoleEntry() Entry {
	return Entry{Name: "console", Sets: Owner, Summary: "sign 1 browser in to your account's Console",
		Flags: []Flag{{Name: "path", Kind: String, Value: "PATH",
			Help: "the Console page that the browser opens once it is signed in, such as /servers, and / when it is not given"}},
		Output:  "console --json (cmd/tilism/JSON.md)",
		Example: "tilism console --path /servers", Handler: consoleHandler}
}

// consoleSignals end a run as the end of its stdin does: SIGTERM, which the app sends, and the terminal's Ctrl-C.
var consoleSignals = []os.Signal{syscall.SIGTERM, os.Interrupt}

type consoleRun func(ctx context.Context, path string, p console.Prompter) (console.Result, error)

// consoleHandler's other output to the owner goes to stderr, so that stdout holds only the form's own.
func consoleHandler(ctx context.Context, c *Call) error {
	a := c.adminFor()
	a.Out = c.Stderr
	return consoleOver(console.Owner{Admin: a, Open: loopback.OpenBrowser}.Run)(ctx, c)
}

// consoleOver holds the path to its grammar as a usage error before anything is read or opened, and SIGTERM and Ctrl-C end the
// run as a closed stdin does.
func consoleOver(run consoleRun) Handler {
	return func(ctx context.Context, c *Call) error {
		if len(c.Args) > 0 {
			return &ExitError{ExitUsage, errors.New("console takes no arguments. Run tilism help console for its form")}
		}
		path := console.DefaultPath
		if c.Has("path") {
			path = c.Values("path")[0]
		}
		if err := console.CheckPath(path); err != nil {
			return &ExitError{ExitUsage, err}
		}
		ctx, stop := signal.NotifyContext(ctx, consoleSignals...)
		defer stop()
		if c.Has("json") {
			return consoleJSON(ctx, c, run, path)
		}
		res, err := run(ctx, path, console.NewWords(console.TypedAnswers(c.Stdin), c.Stderr))
		if err != nil {
			return err
		}
		console.Report(c.Stdout, res)
		return nil
	}
}

// consoleJSON is the `--json` form: JSON Lines on stdout, answers on stdin, and the end of stdin as a cancel. Exit 0 is `done`
// and exit 1 is `stop`, whose `tilism:` line says why. A busy lock or a locked read key met before the first line prints
// no line and exits 75 or 77, and met after one it is a `stop`, at exit 1.
func consoleJSON(ctx context.Context, c *Call, run consoleRun, path string) error {
	ctx, answers, cancel := console.StreamAnswers(ctx, c.Stdin)
	defer cancel()
	lines := console.NewLines(answers, c.Stdout, time.Now)
	res, err := run(ctx, path, lines)
	if code := exitCode(err, false); err != nil && !lines.Printed() && (code == ExitBusy || code == ExitLocked) {
		return err
	}
	if err = errors.Join(err, lines.End(res, err)); err != nil {
		// A new error with the same words, so that no busy lock or locked key in err's chain makes the exit 75 or 77.
		return &ExitError{ExitFailed, errors.New(err.Error())}
	}
	return nil
}
