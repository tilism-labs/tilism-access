// Command rootcheck judges `go test -json` output piped in by the integration targets. It echoes the output, then exits non-zero when any test skipped, when any
// test or package failed, or when no test with the prefix passed. A skip fails because a test that did not run proves nothing, and only a skip that names a test
// counts.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

type event struct {
	Action  string
	Package string
	Test    string
	Output  string
}

func main() {
	prefix := flag.String("prefix", "TestRoot", "the name prefix of the tests that must pass")
	flag.Parse()
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr, *prefix))
}

// run returns the exit status. At least 1 top-level test whose name starts with prefix must pass.
func run(in io.Reader, out, errw io.Writer, prefix string) int {
	var problems []string
	passes := 0
	dec := json.NewDecoder(in)
	for {
		var ev event
		if err := dec.Decode(&ev); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			// Anything that is not an event means the run is not what this checker was written for, so it cannot pass.
			problems = append(problems, fmt.Sprintf("the input is not go test -json: %v", err))
			break
		}
		switch {
		case ev.Action == "output":
			_, _ = io.WriteString(out, ev.Output)
		case ev.Action == "skip" && ev.Test != "":
			problems = append(problems, fmt.Sprintf("skipped: %s %s", ev.Package, ev.Test))
		case ev.Action == "fail":
			problems = append(problems, fmt.Sprintf("failed: %s", strings.TrimSpace(ev.Package+" "+ev.Test)))
		case ev.Action == "pass" && strings.HasPrefix(ev.Test, prefix) && !strings.Contains(ev.Test, "/"):
			passes++
		}
	}
	if passes == 0 {
		problems = append(problems, fmt.Sprintf("no %s test passed", prefix))
	}
	for _, p := range problems {
		_, _ = fmt.Fprintln(errw, "rootcheck:", p)
	}
	if len(problems) > 0 {
		return 1
	}
	_, _ = fmt.Fprintf(errw, "rootcheck: %d %s tests passed, none skipped\n", passes, prefix)
	return 0
}
