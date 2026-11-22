package t1

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/drive"
	"github.com/tilism-labs/tilism-access/e2e/images"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/testvectors"
)

// applyBinary is the tlmaccess-apply that every container runs. A test that needs it without the flag fails, since a
// skip would hide a run that tested nothing.
var applyBinary = flag.String("t1.apply", "", "path of the tlmaccess-apply binary to copy into each container")

const (
	applyDst = packaging.LinuxSbin + "/tlmaccess-apply"

	readyTimeout   = 3 * time.Minute
	commandTimeout = 90 * time.Second
)

var sharedLab = sync.OnceValues(func() (*lab.Lab, error) {
	l, err := lab.New(images.FS)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	return l, l.Sweep(ctx)
})

func labFor(t *testing.T) *lab.Lab {
	t.Helper()
	l, err := sharedLab()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type host struct {
	t         *testing.T
	c         *lab.Container
	row       testvectors.Version
	traits    traits
	server    string
	delivered int
}

func startHost(t *testing.T, row testvectors.Version) *host {
	t.Helper()
	l := labFor(t)
	tag, err := l.Image(row.Service, images.Dockerfile(row.Service))
	if err != nil {
		t.Fatalf("%s: %v", row.Service, err)
	}
	tr := rowTraits[row.Service]
	c, err := l.Start(t.Context(), l.Name(t.Name()), tag, tr.init)
	if err != nil {
		t.Fatalf("%s: %v", row.Service, err)
	}
	h := &host{t: t, c: c, row: row, traits: tr, server: "t1-" + strings.ReplaceAll(row.Service, ".", "-")}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), commandTimeout)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("remove %s: %v", c.Name, err)
		}
	})
	t.Cleanup(h.dumpIfFailed)
	h.waitUntilUp()
	h.checkVersion()
	h.put(lab.File{Path: applyDst, Data: readApply(t), Mode: 0o755})
	return h
}

func (h *host) fatal(a ...any) {
	h.t.Helper()
	h.t.Fatalf("%s: %s", h.row.Service, fmt.Sprint(a...))
}

func (h *host) fatalf(format string, a ...any) {
	h.t.Helper()
	h.t.Fatalf("%s: %s", h.row.Service, fmt.Sprintf(format, a...))
}

func (h *host) logf(format string, a ...any) {
	h.t.Helper()
	h.t.Logf("%s: %s", h.row.Service, fmt.Sprintf(format, a...))
}

func readApply(t *testing.T) []byte {
	t.Helper()
	if *applyBinary == "" {
		t.Fatal("no -t1.apply: pass the path of the tlmaccess-apply binary, as make t1 does")
	}
	b, err := os.ReadFile(*applyBinary)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *host) try(cmd lab.Cmd) lab.Result {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	res, err := h.c.Exec(ctx, cmd)
	if err != nil {
		h.fatalf("%s: %v", strings.Join(cmd.Argv, " "), err)
	}
	return res
}

func (h *host) must(cmd lab.Cmd) []byte {
	h.t.Helper()
	res := h.try(cmd)
	if res.Exit != 0 {
		h.fatalf("%s exited %d:\n%s", strings.Join(cmd.Argv, " "), res.Exit, res.Combined())
	}
	return res.Stdout
}

func (h *host) put(files ...lab.File) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	if err := h.c.Put(ctx, files...); err != nil {
		h.fatal(err)
	}
}

func (h *host) waitUntilUp() {
	h.t.Helper()
	up := []string{"systemctl", "is-active", "--quiet", "ssh.service", "ssh.socket", "sshd.service", "sshd.socket"}
	if h.traits.init == lab.OpenRC {
		up = []string{"rc-service", "sshd", "status"}
	}
	deadline := time.Now().Add(readyTimeout)
	for {
		last := ""
		for _, argv := range [][]string{up, {"cat", drive.HostKeyPub}} {
			if res := h.try(lab.Cmd{Argv: argv}); res.Exit != 0 {
				last = fmt.Sprintf("%s exited %d: %s", strings.Join(argv, " "), res.Exit, strings.TrimSpace(res.Combined()))
				if strings.Contains(last, "is not running") {
					h.fatalf("the container stopped before sshd was up: %s", last)
				}
				break
			}
		}
		if last == "" {
			return
		}
		if time.Now().After(deadline) {
			h.fatalf("sshd is not up after %s: %s", readyTimeout, last)
		}
		time.Sleep(time.Second)
	}
}

// checkVersion asks ssh and not sshd, because Debian 12's sshd -V prints OpenSSH_9.2 with no patch level that the
// corpus parser takes, while the image installs server and client at one version.
func (h *host) checkVersion() {
	h.t.Helper()
	res := h.try(lab.Cmd{Argv: []string{"ssh", "-V"}})
	if id, ok := testvectors.OpenSSHID(res.Combined()); !ok || id != h.row.ID {
		h.fatalf("ssh in the %s image says %q, and the corpus row says %s:\n%s", h.row.Service, id, h.row.ID, res.Combined())
	}
}

func (h *host) apply(stdin []byte, verb string) lab.Result {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	res, err := h.drive().Verb(ctx, stdin, verb)
	if err != nil {
		h.fatal(err)
	}
	return res
}

func (h *host) drive() drive.Host { return drive.Host{Runner: h.c, Apply: applyDst} }

func (h *host) dumpIfFailed() {
	if !h.t.Failed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(h.t.Context()), commandTimeout)
	defer cancel()
	h.logf("the container is %s; its console:\n%s", h.c.State(ctx), h.c.Logs(ctx))
	if h.traits.init != lab.Systemd {
		return
	}
	for _, argv := range [][]string{{"systemctl", "--failed", "--no-pager"}, {"journalctl", "-b", "--no-pager", "-n", "120"}} {
		res, _ := h.c.Exec(ctx, lab.Cmd{Argv: argv})
		h.logf("%s:\n%s", strings.Join(argv, " "), res.Combined())
	}
}
