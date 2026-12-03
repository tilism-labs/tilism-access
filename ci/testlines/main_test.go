package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

const (
	okPackage = `{"Action":"run","Package":"x.test/pass","Test":"TestOK"}
{"Action":"output","Package":"x.test/pass","Test":"TestOK","Output":"=== RUN   TestOK\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/pass","Test":"TestOK","Output":"    p_test.go:5: a log line of a passing test\n"}
{"Action":"output","Package":"x.test/pass","Test":"TestOK","Output":"--- PASS: TestOK (0.00s)\n","OutputType":"frame"}
{"Action":"pass","Package":"x.test/pass","Test":"TestOK","Elapsed":0}
{"Action":"output","Package":"x.test/pass","Output":"TestMain's own line, which go test does not print for a passing package\n"}
{"Action":"output","Package":"x.test/pass","Output":"PASS\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/pass","Output":"ok  \tx.test/pass\t0.25s\n"}
{"Action":"pass","Package":"x.test/pass","Elapsed":0.25}
`
	failingSubtest = `{"Action":"run","Package":"x.test/failsub","Test":"TestParent"}
{"Action":"output","Package":"x.test/failsub","Test":"TestParent","Output":"=== RUN   TestParent\n","OutputType":"frame"}
{"Action":"run","Package":"x.test/failsub","Test":"TestParent/good"}
{"Action":"output","Package":"x.test/failsub","Test":"TestParent/good","Output":"--- PASS: TestParent/good (0.00s)\n","OutputType":"frame"}
{"Action":"pass","Package":"x.test/failsub","Test":"TestParent/good","Elapsed":0}
{"Action":"run","Package":"x.test/failsub","Test":"TestParent/bad"}
{"Action":"output","Package":"x.test/failsub","Test":"TestParent/bad","Output":"    p_test.go:7: the bad row failed\n","OutputType":"error"}
{"Action":"output","Package":"x.test/failsub","Test":"TestParent/bad","Output":"--- FAIL: TestParent/bad (0.00s)\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/failsub","Test":"TestParent/bad","Elapsed":1.5}
{"Action":"output","Package":"x.test/failsub","Test":"TestParent","Output":"--- FAIL: TestParent (0.00s)\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/failsub","Test":"TestParent","Elapsed":1.5}
{"Action":"output","Package":"x.test/failsub","Output":"FAIL\tx.test/failsub\t1.6s\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/failsub","Elapsed":1.6}
`
	failingParent = `{"Action":"run","Package":"x.test/failpar","Test":"TestParent"}
{"Action":"run","Package":"x.test/failpar","Test":"TestParent/good"}
{"Action":"output","Package":"x.test/failpar","Test":"TestParent/good","Output":"--- PASS: TestParent/good (0.00s)\n","OutputType":"frame"}
{"Action":"pass","Package":"x.test/failpar","Test":"TestParent/good","Elapsed":0}
{"Action":"output","Package":"x.test/failpar","Test":"TestParent","Output":"    p_test.go:9: the parent's own check failed\n","OutputType":"error"}
{"Action":"output","Package":"x.test/failpar","Test":"TestParent","Output":"--- FAIL: TestParent (0.00s)\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/failpar","Test":"TestParent","Elapsed":0.3}
{"Action":"output","Package":"x.test/failpar","Output":"FAIL\tx.test/failpar\t0.4s\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/failpar","Elapsed":0.4}
`
	panicking = `{"Action":"run","Package":"x.test/pnc","Test":"TestBoom"}
{"Action":"output","Package":"x.test/pnc","Test":"TestBoom","Output":"--- FAIL: TestBoom (0.00s)\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/pnc","Test":"TestBoom","Output":"panic: boom [recovered, repanicked]\n"}
{"Action":"output","Package":"x.test/pnc","Test":"TestBoom","Output":"goroutine 7 [running]:\n"}
{"Action":"fail","Package":"x.test/pnc","Test":"TestBoom","Elapsed":0}
{"Action":"output","Package":"x.test/pnc","Output":"FAIL\tx.test/pnc\t0.004s\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/pnc","Elapsed":0.004}
`
	// A goroutine that TestOK left panics after the test's --- PASS line, while the parallel TestSlow still runs.
	// test2json gives the panic to TestOK and sends TestOK's pass event after it.
	strayPanic = `{"Action":"run","Package":"x.test/stray","Test":"TestOK"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"=== RUN   TestOK\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"=== PAUSE TestOK\n","OutputType":"frame"}
{"Action":"pause","Package":"x.test/stray","Test":"TestOK"}
{"Action":"run","Package":"x.test/stray","Test":"TestSlow"}
{"Action":"output","Package":"x.test/stray","Test":"TestSlow","Output":"=== RUN   TestSlow\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/stray","Test":"TestSlow","Output":"=== PAUSE TestSlow\n","OutputType":"frame"}
{"Action":"pause","Package":"x.test/stray","Test":"TestSlow"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"=== CONT  TestOK\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"--- PASS: TestOK (0.00s)\n","OutputType":"frame"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"panic: send on closed channel\n"}
{"Action":"output","Package":"x.test/stray","Test":"TestOK","Output":"goroutine 9 [running]:\n"}
{"Action":"pass","Package":"x.test/stray","Test":"TestOK","Elapsed":0}
{"Action":"output","Package":"x.test/stray","Output":"FAIL\tx.test/stray\t0.3s\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/stray","Elapsed":0.3}
`
	buildFailure = `{"ImportPath":"x.test/dep [x.test/dep.test]","Action":"build-output","Output":"# x.test/dep [x.test/dep.test]\n"}
{"ImportPath":"x.test/dep [x.test/dep.test]","Action":"build-output","Output":"dep/p_test.go:5:44: cannot use \"s\" (untyped string constant) as int value\n"}
{"ImportPath":"x.test/dep [x.test/dep.test]","Action":"build-fail"}
{"Action":"start","Package":"x.test/dep"}
{"Action":"output","Package":"x.test/dep","Output":"FAIL\tx.test/dep [build failed]\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/dep","Elapsed":0,"FailedBuild":"x.test/dep [x.test/dep.test]"}
{"Action":"output","Package":"x.test/user","Output":"FAIL\tx.test/user [build failed]\n","OutputType":"frame"}
{"Action":"fail","Package":"x.test/user","Elapsed":0,"FailedBuild":"x.test/dep [x.test/dep.test]"}
`
	// go test reports an error that belongs to no package, such as a loader error, with no ImportPath, between the
	// final events of 2 packages that passed.
	buildOutputOfNoPackage = `{"Action":"output","Package":"x.test/first","Output":"ok  \tx.test/first\t0.1s\n"}
{"Action":"pass","Package":"x.test/first","Elapsed":0.1}
{"ImportPath":"","Action":"build-output","Output":"go: warning: a loader message that belongs to no package\n"}
{"Action":"output","Output":"go test's own line, after the loader message\n"}
{"Action":"output","Package":"x.test/second","Output":"ok  \tx.test/second\t0.1s\n"}
{"Action":"pass","Package":"x.test/second","Elapsed":0.1}
`
	noTestFiles = `{"Action":"start","Package":"x.test/notests"}
{"Action":"output","Package":"x.test/notests","Output":"?   \tx.test/notests\t[no test files]\n"}
{"Action":"skip","Package":"x.test/notests","Elapsed":0}
`
	unclaimedBuild = `{"ImportPath":"x.test/dep [x.test/dep.test]","Action":"build-output","Output":"# x.test/dep [x.test/dep.test]\n"}
{"ImportPath":"x.test/dep [x.test/dep.test]","Action":"build-output","Output":"dep/p_test.go:5:44: cannot use \"s\" (untyped string constant) as int value\n"}
`
	// go test never says pass for a package with a failed test, but a TESTPKG pass is the collector's proof of a pass.
	doneDespiteFailure = `{"Action":"run","Package":"x.test/odd","Test":"TestA"}
{"Action":"fail","Package":"x.test/odd","Test":"TestA","Elapsed":0.1}
{"Action":"pass","Package":"x.test/odd","Elapsed":0.2}
`
	// The binary exited 0 with a test still running, so test2json took the exit status for a pass.
	neverEnded = `{"Action":"run","Package":"x.test/hang","Test":"TestDone"}
{"Action":"pass","Package":"x.test/hang","Test":"TestDone","Elapsed":0}
{"Action":"run","Package":"x.test/hang","Test":"TestHang"}
{"Action":"output","Package":"x.test/hang","Test":"TestHang","Output":"=== RUN   TestHang\n","OutputType":"frame"}
{"Action":"pass","Package":"x.test/hang","Elapsed":0.2}
`
	bareFail = `{"Action":"run","Package":"x.test/main","Test":"TestA"}
{"Action":"pass","Package":"x.test/main","Test":"TestA","Elapsed":0}
{"Action":"output","Package":"x.test/main","Output":"FAIL\n","OutputType":"frame"}
{"Action":"pass","Package":"x.test/main","Elapsed":0.2}
`
	cutShort = `{"Action":"run","Package":"x.test/cut","Test":"TestA"}
{"Action":"output","Package":"x.test/cut","Test":"TestA","Output":"signal: killed\n"}
`
	notAnEvent = `{"Action":"pass","Package":"x.test/pass","Elapsed":0.25}
go: some text that go test -json should not print on stdout
`
)

// bulky is a failing package whose log is much larger than a cap of a few hundred bytes. Its first line says why it
// failed, and its last line is the dump that a run ends with.
func bulky() string {
	var b strings.Builder
	event := func(action, test, text string) {
		fmt.Fprintf(&b, `{"Action":%q,"Package":"x.test/bulk","Test":%q,"Output":%q}`+"\n", action, test, text)
	}
	event("run", "TestBulk", "")
	event("output", "TestBulk", "EARLY-FAILURE-TEXT\n")
	for i := range 40 {
		event("output", "TestBulk", fmt.Sprintf("filler line %02d of a test that logs a lot\n", i))
	}
	event("output", "TestBulk", "LATE-DUMP\n")
	b.WriteString(`{"Action":"fail","Package":"x.test/bulk","Test":"TestBulk","Elapsed":0.1}` + "\n")
	b.WriteString(`{"Action":"fail","Package":"x.test/bulk","Elapsed":0.2}` + "\n")
	return b.String()
}

func interleave(a, b string) string {
	as, bs := strings.SplitAfter(a, "\n"), strings.SplitAfter(b, "\n")
	var out strings.Builder
	for i := 0; i < max(len(as), len(bs)); i++ {
		if i < len(as) {
			out.WriteString(as[i])
		}
		if i < len(bs) {
			out.WriteString(bs[i])
		}
	}
	return out.String()
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestRunWritesGoTestsOutputAndOneLinePerFailedTestAndPackage(t *testing.T) {
	for _, c := range []struct {
		name       string
		input      string
		heldCap    int
		failWrites bool
		status     int
		lines      []string
		out        []string
		order      []string
		once       []string
		notOut     []string
	}{
		{
			name:   "a passing package prints its ok line and not its tests or TestMain's own lines",
			input:  okPackage,
			lines:  []string{`TLA-TESTPKG {"pkg":"x.test/pass","result":"pass","elapsed_s":0.25}`},
			out:    []string{"ok  \tx.test/pass\t0.25s\n"},
			notOut: []string{"=== RUN", "a log line of a passing test", "PASS", "TestMain's own line"},
		},
		{
			name:  "a failed subtest has the only TESTFAIL line, its parent has none, and the passing sibling is not printed",
			input: failingSubtest,
			lines: []string{
				`TLA-TESTFAIL {"pkg":"x.test/failsub","test":"TestParent/bad","elapsed_s":1.5}`,
				`TLA-TESTPKG {"pkg":"x.test/failsub","result":"fail","elapsed_s":1.6}`,
			},
			out:    []string{"p_test.go:7: the bad row failed\n", "--- FAIL: TestParent (0.00s)\n", "FAIL\tx.test/failsub\t1.6s\n"},
			notOut: []string{"TestParent/good"},
		},
		{
			name:  "a parent that fails on its own, with every subtest passing, gets its TESTFAIL line",
			input: failingParent,
			lines: []string{
				`TLA-TESTFAIL {"pkg":"x.test/failpar","test":"TestParent","elapsed_s":0.3}`,
				`TLA-TESTPKG {"pkg":"x.test/failpar","result":"fail","elapsed_s":0.4}`,
			},
			out: []string{"p_test.go:9: the parent's own check failed\n"},
		},
		{
			name:  "a panic is a failed test and its stack is printed",
			input: panicking,
			lines: []string{
				`TLA-TESTFAIL {"pkg":"x.test/pnc","test":"TestBoom","elapsed_s":0}`,
				`TLA-TESTPKG {"pkg":"x.test/pnc","result":"fail","elapsed_s":0.004}`,
			},
			out: []string{"panic: boom [recovered, repanicked]\n", "goroutine 7 [running]:\n"},
		},
		{
			name:   "a panic that test2json gave to a passed test is printed, and the package fails with no TESTFAIL line",
			input:  strayPanic,
			lines:  []string{`TLA-TESTPKG {"pkg":"x.test/stray","result":"fail","elapsed_s":0.3}`},
			out:    []string{"panic: send on closed channel\n", "goroutine 9 [running]:\n"},
			notOut: []string{"=== CONT", "--- PASS"},
		},
		{
			name:  "a build failure is a failed package with no test, and its error is printed once for 2 packages",
			input: buildFailure,
			lines: []string{
				`TLA-TESTPKG {"pkg":"x.test/dep","result":"fail","elapsed_s":0}`,
				`TLA-TESTPKG {"pkg":"x.test/user","result":"fail","elapsed_s":0}`,
			},
			out:  []string{"FAIL\tx.test/dep [build failed]\n", "FAIL\tx.test/user [build failed]\n"},
			once: []string{"cannot use \"s\" (untyped string constant) as int value\n"},
		},
		{
			name:  "build output of no package is printed where it comes, before the next line of go test's own",
			input: buildOutputOfNoPackage,
			lines: []string{
				`TLA-TESTPKG {"pkg":"x.test/first","result":"pass","elapsed_s":0.1}`,
				`TLA-TESTPKG {"pkg":"x.test/second","result":"pass","elapsed_s":0.1}`,
			},
			order: []string{"a loader message that belongs to no package\n", "go test's own line, after the loader message\n"},
			once:  []string{"a loader message that belongs to no package\n"},
		},
		{
			name:  "a package with no test files is a skip and prints go test's line",
			input: noTestFiles,
			lines: []string{`TLA-TESTPKG {"pkg":"x.test/notests","result":"skip","elapsed_s":0}`},
			out:   []string{"?   \tx.test/notests\t[no test files]\n"},
		},
		{
			name:  "a package that says pass with a failed test is reported as fail",
			input: doneDespiteFailure,
			lines: []string{
				`TLA-TESTFAIL {"pkg":"x.test/odd","test":"TestA","elapsed_s":0.1}`,
				`TLA-TESTPKG {"pkg":"x.test/odd","result":"fail","elapsed_s":0.2}`,
			},
		},
		{
			name:  "a package that says pass with a test that never ended is reported as fail, with no TESTFAIL line",
			input: neverEnded,
			lines: []string{`TLA-TESTPKG {"pkg":"x.test/hang","result":"fail","elapsed_s":0.2}`},
		},
		{
			name:  "a package that says pass after a bare FAIL line is reported as fail",
			input: bareFail,
			lines: []string{`TLA-TESTPKG {"pkg":"x.test/main","result":"fail","elapsed_s":0.2}`},
			out:   []string{"FAIL\n"},
		},
		{
			name:  "a package that never ends has its output printed and no TLA line",
			input: cutShort,
			out:   []string{"testlines: x.test/cut did not end, so its output follows and it has no TLA line\n", "signal: killed\n"},
		},
		{
			name:  "build output that no package claims is printed once at the end, with no TLA line",
			input: unclaimedBuild,
			out:   []string{"# x.test/dep [x.test/dep.test]\n"},
			once:  []string{"cannot use \"s\" (untyped string constant) as int value\n"},
		},
		{
			name:   "a line that is not an event is copied and fails the run, and the events around it still convert",
			input:  notAnEvent,
			status: 1,
			lines:  []string{`TLA-TESTPKG {"pkg":"x.test/pass","result":"pass","elapsed_s":0.25}`},
			out:    []string{"go: some text that go test -json should not print on stdout\n"},
		},
		{
			name:  "2 packages whose events interleave line by line each get their own output and lines",
			input: interleave(okPackage, failingSubtest),
			lines: []string{
				`TLA-TESTPKG {"pkg":"x.test/pass","result":"pass","elapsed_s":0.25}`,
				`TLA-TESTFAIL {"pkg":"x.test/failsub","test":"TestParent/bad","elapsed_s":1.5}`,
				`TLA-TESTPKG {"pkg":"x.test/failsub","result":"fail","elapsed_s":1.6}`,
			},
			order:  []string{"ok  \tx.test/pass\t0.25s\n", "p_test.go:7: the bad row failed\n", "FAIL\tx.test/failsub\t1.6s\n"},
			notOut: []string{"a log line of a passing test"},
		},
		{
			name:    "past the cap a failing package keeps its first and last lines and says how much it cut, and its lines do not change",
			input:   bulky(),
			heldCap: 400,
			lines: []string{
				`TLA-TESTFAIL {"pkg":"x.test/bulk","test":"TestBulk","elapsed_s":0.1}`,
				`TLA-TESTPKG {"pkg":"x.test/bulk","result":"fail","elapsed_s":0.2}`,
			},
			order: []string{
				"EARLY-FAILURE-TEXT\n", "filler line 01", "1476 bytes of the output of x.test/bulk were cut here\n",
				"filler line 38", "LATE-DUMP\n",
			},
			notOut: []string{"filler line 02", "filler line 37"},
		},
		{
			name:       "a write error on stdout fails the run",
			input:      okPackage,
			failWrites: true,
			status:     1,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			var w io.Writer = &out
			if c.failWrites {
				w = brokenWriter{}
			}
			limit := heldCap
			if c.heldCap > 0 {
				limit = c.heldCap
			}
			if got := run(strings.NewReader(c.input), w, &errw, limit); got != c.status {
				t.Errorf("exit %d, want %d (%s)", got, c.status, errw.String())
			}
			var human, lines []string
			for _, l := range strings.SplitAfter(out.String(), "\n") {
				if strings.HasPrefix(l, "TLA-") {
					lines = append(lines, strings.TrimSuffix(l, "\n"))
				} else {
					human = append(human, l)
				}
			}
			if strings.Join(lines, "\n") != strings.Join(c.lines, "\n") {
				t.Errorf("TLA lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(c.lines, "\n"))
			}
			text := strings.Join(human, "")
			for _, s := range c.out {
				if !strings.Contains(text, s) {
					t.Errorf("output lacks %q:\n%s", s, text)
				}
			}
			for _, s := range c.notOut {
				if strings.Contains(text, s) {
					t.Errorf("output holds %q:\n%s", s, text)
				}
			}
			for _, s := range c.once {
				if n := strings.Count(text, s); n != 1 {
					t.Errorf("output holds %q %d times, want 1:\n%s", s, n, text)
				}
			}
			rest := text
			for _, s := range c.order {
				i := strings.Index(rest, s)
				if i < 0 {
					t.Errorf("output lacks %q after the lines before it:\n%s", s, text)
					break
				}
				rest = rest[i+len(s):]
			}
		})
	}
}
