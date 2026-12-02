package runner

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCommandGivesAProgramOnlyTheStandardInputItIsPinnedTo(t *testing.T) {
	d := dir(t)
	for _, name := range []string{"chpasswd", "id", "sshd", "systemd-run", "tlmaccess-apply", "tlmaccess-ca"} {
		put(t, filepath.Join(d, name), "", 0o755)
	}
	oneShot := func(verb string) []string {
		return []string{"--pipe", "--wait", "--quiet", "--collect", "--unit=tlmaccess-apply-oneshot-1.service", "-p", "IPAddressDeny=any",
			"-p", "RestrictAddressFamilies=AF_UNIX", "--", filepath.Join(d, "tlmaccess-apply"), verb}
	}
	onTerminal := append([]string{"--pty"}, oneShot("join")[1:]...)
	h := newHost(tools{programs: linuxTools().programs, dirs: []string{d}})
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, peer := os.NewFile(uintptr(fds[0]), "conn"), os.NewFile(uintptr(fds[1]), "peer")
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	zero, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{conn, peer, pipeR, pipeW, zero} {
		defer func() { _ = f.Close() }()
	}
	const probe = "tlmaccess-probe:*\n"
	for _, c := range []struct {
		name  string
		args  []string
		stdin io.Reader
		want  error
	}{
		{"chpasswd", []string{"-e"}, strings.NewReader(probe), nil},
		{"chpasswd", []string{"-e"}, nil, nil},
		{"chpasswd", []string{"-e"}, strings.NewReader("root:$6$salt$hash\n"), ErrBadStdin},
		{"chpasswd", []string{"-e"}, strings.NewReader(probe + "root:$6$salt$hash\n"), ErrBadStdin},
		{"id", []string{"-nG", "alice"}, strings.NewReader(""), ErrBadStdin},
		{"sshd", []string{"-i", "-e", "-f", "/dev/null"}, conn, nil},
		{"sshd", []string{"-i", "-e", "-f", "/dev/null"}, strings.NewReader("SSH-2.0-x\r\n"), ErrBadStdin},
		{"sshd", []string{"-i", "-e", "-f", "/dev/null"}, pipeR, ErrBadStdin},
		{"sshd", []string{"-t"}, conn, ErrBadStdin},
		{"systemd-run", oneShot("enroll"), strings.NewReader(strings.Repeat("a", OneShotStdinMax)), nil},
		{"systemd-run", oneShot("enroll"), strings.NewReader(strings.Repeat("a", OneShotStdinMax+1)), ErrBadStdin},
		{"systemd-run", oneShot("receive"), strings.NewReader(strings.Repeat("a", ReceiveStdinMax)), nil},
		{"systemd-run", oneShot("receive"), strings.NewReader(strings.Repeat("a", ReceiveStdinMax+1)), ErrBadStdin},
		{"systemd-run", oneShot("write-delegate-config"), strings.NewReader(strings.Repeat("a", DelegateConfigStdinMax)), nil},
		{"systemd-run", oneShot("write-delegate-config"), strings.NewReader(strings.Repeat("a", DelegateConfigStdinMax+1)), ErrBadStdin},
		{"systemd-run", oneShot("anchor-policy"), strings.NewReader(strings.Repeat("a", PolicyAnchorStdinMax)), nil},
		{"systemd-run", oneShot("anchor-policy"), strings.NewReader(strings.Repeat("a", PolicyAnchorStdinMax+1)), ErrBadStdin},
		{"systemd-run", oneShot("confirm"), strings.NewReader("anchor"), ErrBadStdin},
		{"tlmaccess-ca", []string{"--start"}, strings.NewReader(strings.Repeat("a", CAStartStdinMax)), nil},
		{"tlmaccess-ca", []string{"--start"}, strings.NewReader(strings.Repeat("a", CAStartStdinMax+1)), ErrBadStdin},
		{"tlmaccess-ca", []string{"--keygen"}, strings.NewReader("{}"), ErrBadStdin},
		{"systemd-run", onTerminal, pipeR, ErrBadStdin},
		{"systemd-run", onTerminal, zero, ErrBadStdin},
	} {
		e, err := h.command(Cmd{Name: c.name, Args: c.args, Stdin: c.stdin})
		if !errors.Is(err, c.want) {
			t.Errorf("command(%s %q, stdin %T) = %v, want %v", c.name, c.args, c.stdin, err, c.want)
			continue
		}
		if c.name == "chpasswd" && c.stdin != nil && err == nil {
			if got, _ := io.ReadAll(e.Stdin); string(got) != probe {
				t.Errorf("chpasswd's child reads %q, want the pinned %q", got, probe)
			}
		}
	}
}
