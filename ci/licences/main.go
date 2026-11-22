// Command licences fails when a third-party module in the build graph is GPL, LGPL or AGPL, or has a licence that
// cannot be identified. Exit status is 0 when every module passes, 1 when one fails, and 2 when the check could not
// run.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
)

const (
	exitFail  = 1
	exitError = 2
)

// say writes to a report stream. A failed write to stdout or stderr has nowhere to be reported.
func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, pinnedExceptions()))
}

func run(args []string, stdout, stderr io.Writer, exceptions []exception) int {
	fs := flag.NewFlagSet("licences", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "directory of the module to check")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	platforms := fs.Args()
	if len(platforms) == 0 {
		say(stderr, "licences: name at least one goos/goarch platform\n")
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var pkgs []pkg
	for _, p := range platforms {
		goos, goarch, ok := strings.Cut(p, "/")
		if !ok || goos == "" || goarch == "" {
			say(stderr, "licences: platform %q is not goos/goarch\n", p)
			return exitError
		}
		got, err := listPackages(ctx, *root, goos, goarch)
		if err != nil {
			say(stderr, "licences: %v\n", err)
			return exitError
		}
		pkgs = append(pkgs, got...)
	}

	results, err := check(groupModules(pkgs), exceptions, mainModulePath(pkgs) == openModule)
	if err != nil {
		say(stderr, "licences: %v\n", err)
		return exitError
	}
	return report(stdout, stderr, results, platforms)
}

func report(stdout, stderr io.Writer, results []result, platforms []string) int {
	if len(results) == 0 {
		say(stdout, "licences: no third-party modules in the build graph (%s)\n", strings.Join(platforms, ", "))
		return 0
	}
	failed := 0
	for _, r := range results {
		status := "ok"
		if r.problem != "" {
			status = "FAIL"
			failed++
		}
		note := ""
		if r.excused != "" {
			note = " (exception: " + r.excused + ")"
		}
		say(stdout, "%-4s %s@%s  %s%s\n", status, r.module.path, r.module.version, strings.Join(r.licences, "+"), note)
		if r.problem != "" {
			say(stderr, "licences: %s@%s: %s\n", r.module.path, r.module.version, r.problem)
		}
	}
	if failed > 0 {
		say(stderr, "licences: %d of %d modules failed\n", failed, len(results))
		return exitFail
	}
	say(stdout, "licences: %d modules, none copyleft or unidentified\n", len(results))
	return 0
}
