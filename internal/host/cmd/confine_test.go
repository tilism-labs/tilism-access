//go:build unix

package cmd

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

func TestARootVerbRunsUnderSystemdRunOnlyWhereItMust(t *testing.T) {
	const (
		session = "0::/user.slice/user-0.slice/session-3.scope\n"
		inUnit  = "0::/system.slice/tlmaccess-apply-oneshot-7.service\n"
	)
	anch := anchor(t, testTenant)
	both := []string{"systemd-run", Name}
	joinArgs := []string{"join", "--coordinator", testCoordinator, "--pin", testPin}
	for _, c := range []struct {
		name       string
		args       []string
		stdin      string
		systemd    bool
		cgroup     string
		have       []string
		tweak      func(*rig)
		code       int
		shot, here bool
		childStdin string
		inLog      []string
		notInLog   []string
		inErr      string
		wantErr    string
	}{
		{name: "a session's confirm runs under the apply sandbox and exits with the child's code", args: []string{"confirm"}, systemd: true, cgroup: session, have: both,
			code: 7, shot: true, inLog: []string{`"-p" "IPAddressDeny=any"`, `"-p" "RestrictAddressFamilies=AF_UNIX"`, `"-p" "PrivateTmp=yes"`,
				`"-p" "RuntimeDirectory=sshd"`, `"-p" "RuntimeDirectoryMode=0755"`, `"-p" "RuntimeDirectoryPreserve=yes"`, `"-p" "RuntimeMaxSec=2400"`, `"--setenv=GOMEMLIMIT=80MiB"`, "  deadline true\n"}},
		{name: "a process in a one-shot's unit runs the verb as it is", args: []string{"confirm"}, systemd: true, cgroup: inUnit, have: both, here: true},
		{name: "enroll's anchor reaches the child's standard input, and its SUDO_USER the child's", args: []string{"enroll"}, stdin: anch, systemd: true, cgroup: session, have: both,
			shot: true, childStdin: anch, tweak: func(r *rig) { r.sudoUser = "aarajh" }, inLog: []string{`"--setenv=SUDO_USER=aarajh"`}},
		{name: "a SUDO_USER that no answer takes does not reach the child", args: []string{"enroll"}, stdin: anch, systemd: true, cgroup: session, have: both,
			shot: true, childStdin: anch, tweak: func(r *rig) { r.sudoUser = "root" }, notInLog: []string{"SUDO_USER"}},
		{name: "receive's push reaches the child's standard input", args: []string{"receive"}, stdin: "a push", systemd: true, cgroup: session, have: both,
			shot: true, childStdin: "a push"},
		{name: "receive with an argument is refused before the confining parent reads the push", args: []string{"receive", "extra"}, stdin: "a push", systemd: true,
			cgroup: session, have: both, code: exitUsage, inErr: "Usage: tlmaccess-apply receive"},
		{name: "write-delegate-config with an argument is refused before the confining parent reads the config", args: []string{"write-delegate-config", "extra"},
			stdin: oneRuleFile, systemd: true, cgroup: session, have: both, code: exitUsage, inErr: "Usage: tlmaccess-apply write-delegate-config"},
		{name: "anchor-policy with an argument is refused before the confining parent reads the anchor", args: []string{"anchor-policy", "extra"},
			stdin: "an anchor", systemd: true, cgroup: session, have: both, code: exitUsage, inErr: "Usage: tlmaccess-apply anchor-policy"},
		{name: "verify-release keeps the host's /tmp", args: []string{"verify-release", "/srv/release"}, systemd: true, cgroup: session, have: both,
			code: 7, shot: true, inLog: []string{`"-p" "ProtectSystem=strict"`}, notInLog: []string{"PrivateTmp"}},
		{name: "a join on a terminal runs under --pty with root's terminal for its 80 minutes, given the server's addresses", args: joinArgs, systemd: true,
			cgroup: session, have: both, shot: true, tweak: func(r *rig) { joinHost(r, testTerminal(r.t)) },
			inLog: []string{`"--pty"`, `"-p" "RuntimeMaxSec=4800"`, `"--self-addr" "192.0.2.10"`}, notInLog: []string{`"--pipe"`, "fe80::1"}},
		{name: "a join with a code file and no terminal runs under --pipe for its 80 minutes, and the parent makes the file and removes it after",
			args: append(joinArgs, "--code-out", "CODE", "--expect-account", exampleCheck), systemd: true, cgroup: session, have: both, shot: true,
			tweak:    func(r *rig) { joinHost(r, nil) },
			inLog:    []string{`"--pipe"`, `"-p" "RuntimeMaxSec=4800"`, `"--code-stdout"`, `"--expect-account" "` + exampleCheck + `"`, "create ", "remove "},
			notInLog: []string{`"--pty"`, `"--code-out"`}},
		{name: "a join with neither a terminal nor a code file starts no child", args: joinArgs, systemd: true, cgroup: session, have: both, code: exitFail,
			tweak: func(r *rig) { joinHost(r, nil) }, inErr: errJoinNoTerminal.Error()},
		{name: "a join with a code file, no terminal and no account check starts no child and makes no file", args: append(joinArgs, "--code-out", "CODE"),
			systemd: true, cgroup: session, have: both, code: exitFail, tweak: func(r *rig) { joinHost(r, nil) }, inErr: errJoinNoExpect.Error(),
			notInLog: []string{"create "}},
		{name: "a join with both a terminal and a code file starts no child", args: append(joinArgs, "--code-out", "CODE"), systemd: true, cgroup: session,
			have: both, code: exitFail, tweak: func(r *rig) { joinHost(r, testTerminal(r.t)) }, inErr: errJoinCodeOutOnTerminal.Error()},
		{name: "install-units is never confined", args: []string{"install-units"}, systemd: true, cgroup: session, have: both, here: true},
		{name: "a host with no systemd runs the verb as it is", args: []string{"confirm"}, cgroup: session, have: both, here: true},
		{name: "a host without systemd-run refuses the verb", args: []string{"confirm"}, systemd: true, cgroup: session, have: []string{Name}, code: exitFail,
			inErr: "refusing to run without network denial"},
		{name: "a host with no system bus refuses the verb and starts no child", args: []string{"confirm"}, systemd: true, cgroup: session, have: both, code: exitFail,
			tweak: func(r *rig) { r.noBus = true }, wantErr: "tlmaccess-apply: confirm: this host's systemd has no D-Bus system bus, which tlmaccess-apply's confined commands need; install dbus\n"},
		{name: "a host whose platform is not admitted still runs status confined", args: []string{"status"}, systemd: true, cgroup: session, have: both, shot: true,
			tweak: func(r *rig) { r.factsErr = errors.New("the platform id=\"rocky\" is not admitted") }},
		{name: "an init check that fails refuses the verb", args: []string{"confirm"}, systemd: true, cgroup: session, have: both, code: exitFail,
			tweak: func(r *rig) { r.systemdErr = errors.New("no /run") }, inErr: "tell whether systemd runs: no /run"},
		{name: "an unreadable cgroup refuses the verb", args: []string{"confirm"}, systemd: true, have: both, code: exitFail,
			tweak: func(r *rig) { r.cgroupErr = errors.New("no /proc") }, inErr: "no /proc"},
		{name: "a copy that is not the installed binary refuses the verb", args: []string{"confirm"}, systemd: true, cgroup: session, have: both, code: exitFail,
			tweak: func(r *rig) { r.notSelf = true }, inErr: "is not the installed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			r.pipe, r.systemd, r.cgroup = &fakePipeline{r: r}, c.systemd, c.cgroup
			r.fake.Reset()
			r.fake.Have = map[string]bool{}
			for _, name := range c.have {
				r.fake.Have[name] = true
			}
			var got []byte
			r.fake.Script = func(cmd runner.Cmd) ([]byte, error) {
				if cmd.Name != "systemd-run" {
					return nil, nil
				}
				if _, relayed := cmd.Stdin.(*os.File); cmd.Stdin != nil && !relayed {
					got, _ = io.ReadAll(cmd.Stdin)
				}
				if c.code != 0 {
					return nil, runnertest.Exit{Code: c.code}
				}
				return nil, nil
			}
			if c.tweak != nil {
				c.tweak(r)
			}
			for i, a := range c.args {
				if a == "CODE" {
					c.args[i] = filepath.Join(r.paths.Etc, "code")
				}
			}
			if code := r.run(c.stdin, c.args...); code != c.code {
				t.Errorf("%v exited %d (%s); want %d", c.args, code, r.errOut.String(), c.code)
			}
			if shot := strings.Contains(r.fake.Log(), `run "systemd-run"`); shot != c.shot {
				t.Errorf("the verb ran under systemd-run is %v; want %v in\n%s", shot, c.shot, r.fake.Log())
			}
			if here := r.out.Len() > 0; here != c.here {
				t.Errorf("the verb's body ran in this process is %v; want %v (out %q, err %q)", here, c.here, r.out.String(), r.errOut.String())
			}
			if string(got) != c.childStdin {
				t.Errorf("the child read %d bytes of standard input, want %d", len(got), len(c.childStdin))
			}
			for _, want := range c.inLog {
				if !strings.Contains(r.fake.Log(), want) {
					t.Errorf("the log lacks %q:\n%s", want, r.fake.Log())
				}
			}
			for _, bad := range c.notInLog {
				if strings.Contains(r.fake.Log(), bad) {
					t.Errorf("the log has %q:\n%s", bad, r.fake.Log())
				}
			}
			if !strings.Contains(r.errOut.String(), c.inErr) {
				t.Errorf("standard error is %q; want it to hold %q", r.errOut.String(), c.inErr)
			}
			if c.wantErr != "" && r.errOut.String() != c.wantErr {
				t.Errorf("standard error is %q; want %q", r.errOut.String(), c.wantErr)
			}
		})
	}
}

func joinHost(r *rig, term *os.File) {
	r.join.TTY = func() (*os.File, bool) { return term, term != nil }
	r.join.Addrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.10")}, nil
	}
}

func TestOnlyApplysOwnUnitsCountAsConfined(t *testing.T) {
	for _, c := range []struct {
		cgroup        string
		want, oneShot bool
	}{
		{"0::/system.slice/tlmaccess-apply.service\n", true, false},
		{"0::/system.slice/tlmaccess-apply-oneshot-12.service\n", true, true},
		{"0::/user.slice/user-0.slice/session-3.scope\n", false, false},
		{"12:cpu,cpuacct:/user.slice\n1:name=systemd:/system.slice/tlmaccess-apply.service\n", true, false},
		{"0::/system.slice/tlmaccess-apply-oneshot-x.service\n", false, false},
		{"", false, false},
	} {
		if got := inApplyUnit([]byte(c.cgroup)); got != c.want {
			t.Errorf("inApplyUnit(%q) = %v, want %v", c.cgroup, got, c.want)
		}
		if got := inOneShotUnit([]byte(c.cgroup)); got != c.oneShot {
			t.Errorf("inOneShotUnit(%q) = %v, want %v", c.cgroup, got, c.oneShot)
		}
	}
}

func TestTheOneShotStdinCapsAreWhatTheirVerbsRead(t *testing.T) {
	for _, c := range []struct {
		verb         string
		runnerCap    int
		decoderCap   int
		decoderOwner string
	}{
		{"enroll", runner.OneShotStdinMax, hostanchor.MaxSize, "hostanchor.MaxSize"},
		{"receive", runner.ReceiveStdinMax, wire.MaxPush, "wire.MaxPush"},
		{"write-delegate-config", runner.DelegateConfigStdinMax, delegatecheck.MaxConfig, "delegatecheck.MaxConfig"},
		{"anchor-policy", runner.PolicyAnchorStdinMax, hostanchor.MaxPolicyAnchor, "hostanchor.MaxPolicyAnchor"},
	} {
		if c.runnerCap != c.decoderCap {
			t.Errorf("the runner's cap for %s is %d, and %s is %d; want them equal", c.verb, c.runnerCap, c.decoderOwner, c.decoderCap)
		}
	}
}
