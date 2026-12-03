// Command tlmaccess-approver is the delegated approver.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/approver"
	"github.com/tilism-labs/tilism-access/internal/version"
)

const (
	name        = "tlmaccess-approver"
	description = "Tilism Access: the delegated approver"
)

// The exit codes: 0 for a clean stop (or a printed help or version), 1 for a start that was refused or an approver that
// had to stop, 2 for a command line that is wrong.
const (
	exitFailed = 1
	exitUsage  = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "%s\n\nUsage: %s --config PATH\n       %s gen KEYFILE\n       %s --version\n\n", description, name, name, name)
		fs.PrintDefaults()
	}
	config := fs.String("config", "", "the JSON config file of the approver")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	switch {
	case *showVersion:
		_, _ = fmt.Fprintln(stdout, name, version.String())
		return 0
	case fs.NArg() == 2 && fs.Arg(0) == "gen":
		pub, err := approver.GenerateKey(fs.Arg(1))
		if err != nil {
			return fail(stderr, err)
		}
		_, _ = fmt.Fprintln(stdout, pub)
		return 0
	case fs.NArg() > 0:
		_, _ = fmt.Fprintf(stderr, "%s: unexpected argument %q\n", name, fs.Arg(0))
		return exitUsage
	case *config == "":
		_, _ = fmt.Fprintf(stderr, "%s: --config PATH is required\n", name)
		return exitUsage
	}
	cfg, err := approver.LoadConfig(*config)
	if err != nil {
		return fail(stderr, err)
	}
	if err := approver.Run(ctx, cfg, slog.New(slog.NewJSONHandler(stderr, nil))); err != nil {
		return fail(stderr, err)
	}
	return 0
}

// fail says why the approver stops, on 1 line of stderr. A newline inside the error becomes a space, so that 1 failure is
// 1 log line.
func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "%s: %s\n", name, strings.ReplaceAll(err.Error(), "\n", " "))
	return exitFailed
}
