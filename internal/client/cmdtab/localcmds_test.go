package cmdtab

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/local"
)

type hostReply struct {
	stdout, stderr string
	exit           int
	err            error
}

type fakeServer struct {
	t       *testing.T
	replies []hostReply
	argvs   [][]string
	killed  bool
}

func (f *fakeServer) exec(ctx context.Context, argv, env []string, _ io.Reader, stdout, stderr io.Writer) (int, error) {
	f.t.Helper()
	f.argvs = append(f.argvs, slices.Clone(argv))
	if want := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}; !slices.Equal(env, want) {
		f.t.Errorf("the child's environment is %q, want exactly %q", env, want)
	}
	if len(f.replies) < len(f.argvs) {
		f.t.Fatalf("run %d: %q, and the test has no reply for it", len(f.argvs), argv)
	}
	r := f.replies[len(f.argvs)-1]
	_, _ = io.WriteString(stdout, r.stdout)
	if ctx.Err() != nil {
		f.killed = true
		return 0, ctx.Err()
	}
	_, _ = io.WriteString(stderr, r.stderr)
	return r.exit, r.err
}

const (
	sbin           = "/usr/sbin/tlmaccess-apply"
	rolledBack     = `{"rolled_back":true,"v":1}` + "\n"
	pendingAns     = `{"pending":true,"rolled_back":false,"v":1}` + "\n"
	noteRolledBack = "tlmaccess-apply: danger: this server is rolled back, so it writes no applied report, and the one below is the last from before the rollback\n"
	notePending    = "tlmaccess-apply: danger: this server's rollback is pending: sshd may still serve Tilism Access's drop-in, since its reload has not landed, and each run tries it again\n"
	noteForeign    = "tlmaccess-apply: danger: this server's rollback is pending, since its drop-in path \"/etc/ssh/sshd_config.d/tilism.conf\" holds a file that Tilism Access did not write, " +
		"which sshd may serve; once it is removed, run tlmaccess-apply rollback again\n"
	noteNoReport = "tlmaccess-apply: status: this server has written no applied report yet; sudo tlmaccess-apply pull asks for one\n"
	noteSessions = "tlmaccess-apply: danger: the rollback landed, and a later step of its run failed, so sessions that a revocation ends may still be running\n"
	sealed       = `{"payload":"e30=","sig":"AA=="}` + "\n"
	sudoWarning  = "sudo: unable to resolve host web1: Name or service not known\n"
)

type localRun struct {
	name     string
	yes      bool
	terminal bool
	stdin    string
	goos     string
	missing  bool
	replies  []hostReply
	code     int
	stdout   []string
	stderr   []string
	runs     [][]string
}

func TestLocalRollback(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/x.so")
	t.Setenv("PATH", "/tmp")
	rollbackAsRoot := []string{"/usr/bin/sudo", "-n", sbin, "rollback"}
	atTerminal := []string{"/usr/bin/sudo", sbin, "rollback"}
	landed := hostReply{stdout: rolledBack}
	for _, c := range []localRun{
		{name: "--yes with no terminal runs the verb", yes: true, replies: []hostReply{landed}, code: ExitDone,
			stdout: []string{"Tilism Access is out of sshd on this server, which serves its own sshd configuration now."}, runs: [][]string{rollbackAsRoot}},
		{name: "a y at a terminal runs the verb, which may ask sudo for a password", terminal: true, stdin: "y\n", replies: []hostReply{landed}, code: ExitDone,
			stdout: []string{"serves its own sshd configuration now"}, stderr: []string{"Roll this server back? [y/N]"}, runs: [][]string{atTerminal}},
		{name: "a no at a terminal runs nothing", terminal: true, stdin: "n\n", code: ExitFailed, stderr: []string{"nothing was changed"}},
		{name: "no answer at a terminal is a no", terminal: true, code: ExitFailed, stderr: []string{"nothing was changed"}},
		{name: "no terminal and no --yes is refused before anything runs", code: ExitFailed, stderr: []string{"needs a terminal", "--yes"}},
		{name: "a platform that is not Linux is refused before the question", yes: true, goos: "darwin", code: ExitFailed,
			stderr: []string{"tilism local runs on Linux in v0.1. Run tlmaccess-apply VERB as root."}},
		{name: "a server without tlmaccess-apply is refused before the question", terminal: true, stdin: "y\n", missing: true, code: ExitFailed,
			stderr: []string{"tlmaccess-apply is not installed on this server"}},
		{name: "the question says what stops working", yes: true, replies: []hostReply{landed}, code: ExitDone,
			stderr: []string{"break-glass among them, stop", "If none of your keys is in the accounts' own authorized_keys, you can no longer log in."}, runs: [][]string{rollbackAsRoot}},
		{name: "a note after a landed rollback is exit 3 and is printed quoted", yes: true, replies: []hostReply{{stdout: rolledBack, stderr: noteSessions}}, code: ExitLook,
			stdout: []string{"serves its own sshd configuration now"}, stderr: []string{`"tlmaccess-apply: danger: the rollback landed`}, runs: [][]string{rollbackAsRoot}},
		{name: "an answer with v 2 is no rollback", yes: true, replies: []hostReply{{stdout: `{"rolled_back":true,"v":2}` + "\n"}}, code: ExitFailed,
			stderr: []string{"answer is not one that Tilism Access reads", "v is not 1"}, runs: [][]string{rollbackAsRoot}},
		{name: "an answer that says 2 things is no rollback", yes: true, replies: []hostReply{{stdout: `{"pending":true,"rolled_back":true,"v":1}` + "\n"}}, code: ExitFailed,
			stderr: []string{"not exactly 1 true"}, runs: [][]string{rollbackAsRoot}},
		{name: "an answer that is not JSON is no rollback", yes: true, replies: []hostReply{{stdout: "done\n"}}, code: ExitFailed,
			stderr: []string{"not one that Tilism Access reads"}, runs: [][]string{rollbackAsRoot}},
		{name: "a pending rollback fails and says so, with the host's note", yes: true, replies: []hostReply{{stdout: pendingAns, stderr: notePending, exit: 1}}, code: ExitFailed,
			stderr: []string{`"tlmaccess-apply: danger: this server's rollback is pending`, "The rollback is pending, and every run of the host service tries sshd's reload again. Run tilism local status to see when it lands."},
			runs:   [][]string{rollbackAsRoot}},
		{name: "a pending rollback behind a sudo warning is still pending", yes: true, replies: []hostReply{{stdout: pendingAns, stderr: sudoWarning + notePending, exit: 1}}, code: ExitFailed,
			stderr: []string{"The rollback is pending, and every run"}, runs: [][]string{rollbackAsRoot}},
		{name: "a rolled_back answer with a host exit of 1 is no success, whatever sudo said first", yes: true, replies: []hostReply{{stdout: rolledBack, stderr: sudoWarning, exit: 1}}, code: ExitFailed,
			stderr: []string{"exited 1, so its answer is not taken"}, runs: [][]string{rollbackAsRoot}},
		{name: "a sudo that refuses is a failure that names sudo", yes: true, replies: []hostReply{{stderr: "sudo: a password is required\n", exit: 1}}, code: ExitFailed,
			stderr: []string{`"sudo: a password is required"`, "needs root, through sudo"}, runs: [][]string{rollbackAsRoot}},
		{name: "the host's note is printed escaped", yes: true, replies: []hostReply{{stdout: rolledBack, stderr: "tlmaccess-apply: \x1b[2J\x07 hello\n"}}, code: ExitLook,
			stderr: []string{`\x1b[2J\a hello`}, runs: [][]string{rollbackAsRoot}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeServer{t: t, replies: c.replies}
			out, errOut, err := runLocal(t, f, c, localRollback)
			assertLocal(t, c, f, out, errOut, err)
			if !c.yes && !c.terminal && len(f.argvs) != 0 {
				t.Errorf("a refused rollback ran %q", f.argvs)
			}
			if c.missing && strings.Contains(errOut, rollbackQuestion) {
				t.Errorf("a server without tlmaccess-apply was asked %q", rollbackQuestion)
			}
		})
	}
}

func TestLocalRollbackStopsAChildThatOutgrowsItsCap(t *testing.T) {
	c := localRun{yes: true, code: ExitFailed, stderr: []string{"longer than the cap"}, runs: [][]string{{"/usr/bin/sudo", "-n", sbin, "rollback"}},
		replies: []hostReply{{stdout: strings.Repeat("a", 65<<10)}}}
	f := &fakeServer{t: t, replies: c.replies}
	out, errOut, err := runLocal(t, f, c, localRollback)
	assertLocal(t, c, f, out, errOut, err)
	if !f.killed || strings.Contains(out, "serves its own") {
		t.Errorf("the child was killed: %v, and standard output is %q; want it killed and no rollback said", f.killed, out)
	}
}

func TestLocalStatus(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/x.so")
	t.Setenv("PATH", "/tmp")
	plain := []string{sbin, "status"}
	asRoot := []string{"/usr/bin/sudo", "-n", sbin, "status"}
	const running = `{"running":true,"started":1900000000,"v":1,"version":"v-test"}` + "\n"
	const sealedLine = "This server holds a signed applied-state report. tilism status NAME on an owner device reads it verified."
	for _, c := range []localRun{
		{name: "a report, which is named and not shown", replies: []hostReply{{stdout: running}, {stdout: sealed}}, code: ExitDone,
			stdout: []string{"tlmaccess-apply v-test, last run started 2030-03-17T17:46:40Z, running", sealedLine}, runs: [][]string{plain, asRoot}},
		{name: "a run that finished", replies: []hostReply{{stdout: `{"started":1900000000,"v":1,"version":"v-test"}` + "\n"}, {stdout: sealed}}, code: ExitDone,
			stdout: []string{"last run started 2030-03-17T17:46:40Z, finished"}, runs: [][]string{plain, asRoot}},
		{name: "a host that has not run", replies: []hostReply{{stdout: `{"v":1,"version":"v-test"}` + "\n"}, {stdout: sealed}}, code: ExitDone,
			stdout: []string{"tlmaccess-apply v-test, has not run yet"}, runs: [][]string{plain, asRoot}},
		{name: "a rolled-back host", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: noteRolledBack}}, code: ExitLook,
			stdout: []string{`"tlmaccess-apply: danger: this server is rolled back, so it writes no applied report`, sealedLine}, runs: [][]string{plain, asRoot}},
		{name: "a pending rollback", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: notePending}}, code: ExitLook,
			stdout: []string{`"tlmaccess-apply: danger: this server's rollback is pending: sshd may still serve`}, runs: [][]string{plain, asRoot}},
		{name: "a pending rollback with a foreign file at the drop-in path", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: noteForeign}}, code: ExitLook,
			stdout: []string{`holds a file that Tilism Access did not write`, `/etc/ssh/sshd_config.d/tilism.conf`}, runs: [][]string{plain, asRoot}},
		{name: "a host with no report", replies: []hostReply{{stdout: running}, {stderr: noteNoReport, exit: 1}}, code: ExitLook,
			stdout: []string{`"tlmaccess-apply: status: this server has written no applied report yet; sudo tlmaccess-apply pull asks for one"`}, runs: [][]string{plain, asRoot}},
		{name: "a sudo that refuses leaves the liveness line and says what the rest needs", replies: []hostReply{{stdout: running}, {stderr: "sudo: a password is required\n", exit: 1}},
			code: ExitDone, stdout: []string{"running", "The rest needs root, through sudo."}, runs: [][]string{plain, asRoot}},
		{name: "a host with no report behind a sudo warning is still a host with no report", replies: []hostReply{{stdout: running}, {stderr: sudoWarning + noteNoReport, exit: 1}}, code: ExitLook,
			stdout: []string{"tlmaccess-apply: status: this server has written no applied report yet"}, runs: [][]string{plain, asRoot}},
		{name: "a sudo warning on a clean status is exit 0", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: sudoWarning}}, code: ExitDone,
			stdout: []string{"unable to resolve host", sealedLine}, runs: [][]string{plain, asRoot}},
		{name: "a root status that fails for another reason is exit 1", replies: []hostReply{{stdout: running}, {stderr: "tlmaccess-apply: status: open the spool: permission denied\n", exit: 1}}, code: ExitFailed,
			stderr: []string{"open the spool: permission denied", "tlmaccess-apply status exited 1"}, runs: [][]string{plain, asRoot}},
		{name: "a root status that fails behind a sudo warning with an answer is no refusal", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: sudoWarning, exit: 1}}, code: ExitFailed,
			stderr: []string{"tlmaccess-apply status exited 1"}, runs: [][]string{plain, asRoot}},
		{name: "a server without tlmaccess-apply", missing: true, code: ExitFailed,
			stderr: []string{"tlmaccess-apply is not installed on this server"}},
		{name: "a liveness answer of v 2 is no answer", replies: []hostReply{{stdout: `{"v":2,"version":"v-test"}` + "\n"}}, code: ExitFailed,
			stderr: []string{"no answer that Tilism Access reads", "v is not 1"}, runs: [][]string{plain}},
		{name: "a failed liveness run prints its notes escaped", replies: []hostReply{{stderr: "tlmaccess-apply: \x1b[2J\n", exit: 1}}, code: ExitFailed,
			stderr: []string{`\x1b[2J`, "it exited 1"}, runs: [][]string{plain}},
		{name: "the host's notes are printed escaped", replies: []hostReply{{stdout: running}, {stdout: sealed, stderr: "tlmaccess-apply: danger: \x1b]0;x\x07\n"}}, code: ExitLook,
			stdout: []string{`\x1b]0;x\a`}, runs: [][]string{plain, asRoot}},
		{name: "a platform that is not Linux is refused", goos: "freebsd", code: ExitFailed, stderr: []string{"tilism local runs on Linux in v0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeServer{t: t, replies: c.replies}
			out, errOut, err := runLocal(t, f, c, localStatus)
			assertLocal(t, c, f, out, errOut, err)
			if strings.ContainsRune(out+errOut+errText(err), 0x1b) {
				t.Errorf("a raw escape reached the terminal: %q %q %v", out, errOut, err)
			}
		})
	}
}

func TestLocalCommandsTakeNoArgument(t *testing.T) {
	for name, handler := range map[string]func(context.Context, *Call, local.Runner) error{"rollback": localRollback, "status": localStatus} {
		f := &fakeServer{t: t}
		c := &Call{Args: []string{"web1"}, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}
		err := handler(t.Context(), c, local.Runner{Exec: f.exec, GOOS: "linux"})
		if exitCode(err) != ExitUsage || len(f.argvs) != 0 || !strings.Contains(errText(err), "takes no arguments") {
			t.Errorf("local %s web1 gave %v with %d runs; want a usage error and none", name, err, len(f.argvs))
		}
	}
}

func runLocal(t *testing.T, f *fakeServer, c localRun, handler func(context.Context, *Call, local.Runner) error) (out, errOut string, err error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	call := &Call{Stdin: strings.NewReader(c.stdin), Stdout: &stdout, Stderr: &stderr}
	if c.yes {
		call.flags = map[string][]string{"yes": nil}
	}
	stat := func(name string) (fs.FileInfo, error) {
		if name != sbin {
			t.Errorf("the check looked for %q, want %q", name, sbin)
		}
		if c.missing {
			return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
		}
		return nil, nil
	}
	r := local.Runner{Terminal: c.terminal, Stdin: call.Stdin, GOOS: cmp.Or(c.goos, "linux"), Exec: f.exec, Stat: stat}
	err = handler(t.Context(), call, r)
	return stdout.String(), stderr.String(), err
}

func assertLocal(t *testing.T, c localRun, f *fakeServer, out, errOut string, err error) {
	t.Helper()
	if code := exitCode(err); code != c.code {
		t.Errorf("exit %d (%v), want %d\nstdout: %s\nstderr: %s", code, err, c.code, out, errOut)
	}
	for _, want := range c.stdout {
		if !strings.Contains(out, want) {
			t.Errorf("standard output lacks %q:\n%s", want, out)
		}
	}
	for _, want := range c.stderr {
		if !strings.Contains(errOut+"\n"+errText(err), want) {
			t.Errorf("standard error and the error lack %q:\nstderr: %s\nerror: %v", want, errOut, err)
		}
	}
	if !slices.EqualFunc(f.argvs, c.runs, slices.Equal[[]string]) {
		t.Errorf("the runs were %q, want %q", f.argvs, c.runs)
	}
	if errors.Is(err, local.ErrNotLinux) && len(f.argvs) != 0 {
		t.Errorf("a refused platform ran %q", f.argvs)
	}
}
