// Command testlines reads `go test -json` on stdin and writes go test's plain output plus the TLA-TESTFAIL and
// TLA-TESTPKG lines that the flake collector reads. The exit status is 1 only when stdin cannot be read, holds a line
// that is not a test2json event, or stdout cannot be written. The status of go test decides whether the tests passed,
// so the caller must keep it (set -o pipefail).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
)

const (
	failPrefix = "TLA-TESTFAIL "
	pkgPrefix  = "TLA-TESTPKG "

	// frameOutput is the OutputType test2json gives to the lines it can tell are the test framework's, such as "===
	// RUN" and "PASS".
	frameOutput = "frame"

	// heldCap bounds the memory a package's held lines take: the text of each line plus lineOverhead, and not the bytes
	// of -json that went in.
	heldCap = 20 << 20
)

// frameNoise are the frame lines that only say a test ran or passed. A failing package leaves them out, and keeps the
// rest of its output.
var frameNoise = []string{"=== RUN", "=== CONT", "=== PAUSE", "=== NAME", "--- PASS", "--- SKIP"}

// event is the part of a test2json event that this command reads. Go 1.24 and later also report build output with
// an ImportPath and no Package, and name the failed build on the package's final event in FailedBuild.
type event struct {
	Action      string
	Package     string
	ImportPath  string
	Test        string
	Output      string
	OutputType  string
	FailedBuild string
	Elapsed     float64
}

// testLine is the JSON of a TLA-TESTFAIL line, and pkgLine of a TLA-TESTPKG line. The field order is the contract's.
type testLine struct {
	Pkg     string  `json:"pkg"`
	Test    string  `json:"test"`
	Elapsed float64 `json:"elapsed_s"`
}

type pkgLine struct {
	Pkg     string  `json:"pkg"`
	Result  string  `json:"result"`
	Elapsed float64 `json:"elapsed_s"`
}

// heldLine is 1 output event of a package, kept until the package ends because whether to print it depends on how the
// package ended. summary marks the ok or no-test-files line, the only one that a passing package prints.
type heldLine struct {
	text    string
	summary bool
}

// lineOverhead is what a held line costs besides its text, a round figure over its 24-byte slot in the slice. Without
// it, a package that prints many short lines would hold several times the cap.
const lineOverhead = 32

// heldOutput holds a package's output within limit bytes of memory: the first half of the limit from the start, and the
// last half from the end. It counts the bytes of text that fell between as cut.
type heldOutput struct {
	limit     int
	head      []heldLine
	tail      []heldLine
	headBytes int
	tailBytes int
	cut       int
}

func (h *heldOutput) add(l heldLine) {
	half := h.limit / 2
	cost := len(l.text) + lineOverhead
	// The head is open until a line has gone to the tail, and stays closed after the tail has been emptied, so that
	// the lines keep their order.
	if len(h.tail) == 0 && h.cut == 0 && h.headBytes+cost <= half {
		h.head = append(h.head, l)
		h.headBytes += cost
		return
	}
	h.tail = append(h.tail, l)
	h.tailBytes += cost
	for h.tailBytes > half {
		h.cut += len(h.tail[0].text)
		h.tailBytes -= len(h.tail[0].text) + lineOverhead
		// The slot is zeroed because the slice keeps its backing array, and the array would keep the text alive.
		h.tail[0] = heldLine{}
		h.tail = h.tail[1:]
	}
}

type failedTest struct {
	name    string
	elapsed float64
}

type pkgRun struct {
	held     heldOutput
	running  map[string]bool
	failed   []failedTest
	bareFail bool
}

func (p *pkgRun) endTest(ev event) {
	delete(p.running, ev.Test)
	if ev.Action == "fail" {
		p.failed = append(p.failed, failedTest{ev.Test, ev.Elapsed})
	}
}

// failedOnItsOwn reports whether the package failed whatever its final event says, because a TestMain that swallows the
// code of m.Run, or a binary that exits 0 with a test still running, makes a failed package say pass.
func (p *pkgRun) failedOnItsOwn() bool {
	return len(p.failed) > 0 || len(p.running) > 0 || p.bareFail
}

// leafFailures returns the failed tests that have no failed subtest, by name: a test is dropped when another failed
// test's name starts with its own name and a slash. Counting both would count each flake of a subtest twice.
func (p *pkgRun) leafFailures() []failedTest {
	parents := map[string]bool{}
	for _, f := range p.failed {
		for i := range len(f.name) {
			if f.name[i] == '/' {
				parents[f.name[:i]] = true
			}
		}
	}
	var leaves []failedTest
	for _, f := range p.failed {
		if !parents[f.name] {
			leaves = append(leaves, f)
		}
	}
	return leaves
}

// stickyWriter remembers the first write error, so that the converter checks once at the end and not at each print.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	s.err = err
	return n, err
}

type converter struct {
	out     *stickyWriter
	heldCap int
	pkgs    map[string]*pkgRun
	build   map[string][]string
	invalid int
}

func newConverter(out io.Writer, heldCap int) *converter {
	return &converter{
		out:     &stickyWriter{w: out},
		heldCap: heldCap,
		pkgs:    map[string]*pkgRun{},
		build:   map[string][]string{},
	}
}

func main() {
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr, heldCap))
}

// run converts in to out, holding at most heldCap bytes of output per package, and returns the exit status. Problems
// with the input or the output go to errw.
func run(in io.Reader, out, errw io.Writer, heldCap int) int {
	c := newConverter(out, heldCap)
	readErr := c.consume(in)
	c.flushUnfinished()
	status := 0
	if readErr != nil {
		_, _ = fmt.Fprintf(errw, "testlines: reading stdin: %v\n", readErr)
		status = 1
	}
	if c.invalid > 0 {
		_, _ = fmt.Fprintf(errw, "testlines: %d lines of stdin are not go test -json events, and were copied as they are\n", c.invalid)
		status = 1
	}
	if c.out.err != nil {
		_, _ = fmt.Fprintf(errw, "testlines: writing stdout: %v\n", c.out.err)
		status = 1
	}
	return status
}

// consume handles stdin a line at a time, because a line can be longer than a bufio.Scanner's limit when a test prints
// a long one.
func (c *converter) consume(in io.Reader) error {
	r := bufio.NewReader(in)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			c.handleLine(line)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// handleLine decodes 1 event. A line that is not one is copied to stdout, so that no output of go test is lost, and
// counted, so that the run fails.
func (c *converter) handleLine(line []byte) {
	var ev event
	if err := json.Unmarshal(line, &ev); err != nil || ev.Action == "" {
		c.invalid++
		_, _ = c.out.Write(bytes.TrimRight(line, "\n"))
		_, _ = io.WriteString(c.out, "\n")
		return
	}
	c.handle(ev)
}

func (c *converter) handle(ev event) {
	switch ev.Action {
	case "build-output":
		if ev.ImportPath == "" {
			// Output that belongs to no package, such as an error of the loader, is written as it comes, because no
			// package's final event names it.
			_, _ = io.WriteString(c.out, ev.Output)
			return
		}
		c.build[ev.ImportPath] = append(c.build[ev.ImportPath], ev.Output)
	case "output":
		if ev.Package == "" {
			_, _ = io.WriteString(c.out, ev.Output)
			return
		}
		c.holdOutput(ev)
	case "run":
		if ev.Package != "" && ev.Test != "" {
			c.pkg(ev.Package).running[ev.Test] = true
		}
	case "pass", "fail", "skip":
		switch {
		case ev.Package == "":
		case ev.Test == "":
			c.finish(ev)
		default:
			c.pkg(ev.Package).endTest(ev)
		}
	}
}

func (c *converter) pkg(name string) *pkgRun {
	run, ok := c.pkgs[name]
	if !ok {
		run = &pkgRun{held: heldOutput{limit: c.heldCap}, running: map[string]bool{}}
		c.pkgs[name] = run
	}
	return run
}

// holdOutput keeps an output event until its package ends, and notes what the package's result depends on before the
// cap can cut the line.
func (c *converter) holdOutput(ev event) {
	run := c.pkg(ev.Package)
	if ev.OutputType == frameOutput {
		if isFrameNoise(ev.Output) {
			return
		}
		if ev.Test == "" && strings.TrimRight(ev.Output, "\r\n") == "FAIL" {
			run.bareFail = true
		}
	}
	summary := ev.Test == "" && ev.OutputType != frameOutput && isSummaryLine(ev.Output, ev.Package)
	run.held.add(heldLine{ev.Output, summary})
}

func isFrameNoise(text string) bool {
	text = strings.TrimLeft(text, " ")
	return slices.ContainsFunc(frameNoise, func(prefix string) bool { return strings.HasPrefix(text, prefix) })
}

func isSummaryLine(text, pkg string) bool {
	return strings.HasPrefix(text, "ok  \t"+pkg+"\t") || strings.HasPrefix(text, "?   \t"+pkg+"\t")
}

func (c *converter) finish(ev event) {
	run := c.pkg(ev.Package)
	delete(c.pkgs, ev.Package)

	// go test says pass only when every test passed, but test2json takes the word from the exit status, which a
	// TestMain can hide. The collector takes a pass as proof, so what the events show wins.
	result := ev.Action
	if run.failedOnItsOwn() {
		result = "fail"
	}

	c.printBuild(ev.FailedBuild)
	c.printHeld(ev.Package, &run.held, result == "fail")
	for _, f := range run.leafFailures() {
		c.printLine(failPrefix, testLine{ev.Package, f.name, f.elapsed})
	}
	c.printLine(pkgPrefix, pkgLine{ev.Package, result, ev.Elapsed})
}

// printBuild writes the build output of importPath once, as go test does however many packages fail on it.
func (c *converter) printBuild(importPath string) {
	for _, text := range c.build[importPath] {
		_, _ = io.WriteString(c.out, text)
	}
	delete(c.build, importPath)
}

// printHeld writes a package's held output, and says where bytes were cut. Only the summary line is written when
// everything is false, as for a package that passed.
func (c *converter) printHeld(name string, h *heldOutput, everything bool) {
	write := func(lines []heldLine) {
		for _, l := range lines {
			if everything || l.summary {
				_, _ = io.WriteString(c.out, l.text)
			}
		}
	}
	write(h.head)
	if everything && h.cut > 0 {
		_, _ = fmt.Fprintf(c.out, "testlines: %d bytes of the output of %s were cut here\n", h.cut, name)
	}
	write(h.tail)
}

func (c *converter) printLine(prefix string, v any) {
	_, _ = io.WriteString(c.out, prefix)
	enc := json.NewEncoder(c.out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// flushUnfinished writes what is left when stdin ends: packages that never got a final event, because go test was
// killed, and build output that no package claimed. It writes no TLA line for them, so the collector reads no pass.
func (c *converter) flushUnfinished() {
	for _, name := range slices.Sorted(maps.Keys(c.pkgs)) {
		run, ok := c.pkgs[name]
		if !ok {
			continue
		}
		_, _ = fmt.Fprintf(c.out, "testlines: %s did not end, so its output follows and it has no TLA line\n", name)
		c.printHeld(name, &run.held, true)
	}
	for _, path := range slices.Sorted(maps.Keys(c.build)) {
		c.printBuild(path)
	}
}
