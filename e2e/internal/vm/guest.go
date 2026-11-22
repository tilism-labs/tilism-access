// Package vm boots disposable QEMU guests for the T3 tests on a network that reaches nothing, so a build installed in a guest,
// and a lockout that it causes, touch nothing outside it. The test logs in through a second sshd that the build never
// configures, so a lockout of the owner does not cut the test off.
package vm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
)

const (
	// bootTimeout bounds how long a guest under KVM takes to an sshd that answers. It need not cover emulation, which takes
	// ten times that, because QEMU refuses to start without KVM (qemuArgs asks for accel=kvm).
	bootTimeout = 6 * time.Minute
	// attemptTimeout bounds 1 try of ssh while the guest boots: sshd may accept a connection and then take long to answer.
	attemptTimeout = 30 * time.Second
	connectTimeout = 10
)

type Config struct {
	// Image is the path of the base image, already checked against its pin. The guest never writes it: it is the
	// read-only backing file of the guest's own overlay.
	Image string
	// WorkDir is the directory that holds the guest's overlay, seed and key. It is on the job's disk and never under /tmp.
	WorkDir string
}

type Guest struct {
	// c is nil until Boot is about to start the container, so that [Guest.Close] of a guest that failed before that has no
	// container to remove.
	c        *lab.Container
	dir      string
	key      string
	BootTime time.Duration
}

// Boot starts a guest in a container named name and returns when its sshd lets the harness account in and cloud-init has
// finished. A guest that does not come up is removed with its directory, and the error carries what its console printed.
func Boot(ctx context.Context, l *lab.Lab, name string, cfg Config) (_ *Guest, err error) {
	workDir, err := filepath.Abs(cfg.WorkDir)
	if err != nil {
		return nil, fmt.Errorf("vm: %w", err)
	}
	baseDir, baseName := filepath.Split(cfg.Image)
	baseDir, err = filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("vm: %w", err)
	}
	// docker run -v reads a colon as the end of the path.
	if strings.ContainsAny(workDir+baseDir, ":,") {
		return nil, fmt.Errorf("vm: %q and %q must hold no colon or comma, which docker run -v reads as syntax", workDir, baseDir)
	}
	tag, err := l.Image(qemuService, qemuDockerfile)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(workDir, "guest-")
	if err != nil {
		return nil, fmt.Errorf("vm: %w", err)
	}
	g := &Guest{dir: dir, key: filepath.Join(dir, "harness_key")}
	defer func() {
		if err != nil {
			err = errors.Join(err, g.Close(context.WithoutCancel(ctx)))
		}
	}()

	id, err := randomID()
	if err != nil {
		return nil, err
	}
	keyFile, pub, err := fixture.NewKeyFile()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(g.key, keyFile, 0o600); err != nil {
		return nil, fmt.Errorf("vm: %w", err)
	}
	if err := writeSeed(filepath.Join(dir, "seed"), id, pub); err != nil {
		return nil, err
	}
	if err := prepareDisks(ctx, tag, dir, baseDir, baseName); err != nil {
		return nil, err
	}

	start := time.Now()
	// Set before the start, since a docker run that fails can leave a created container behind.
	g.c = &lab.Container{Name: name}
	if err := startContainer(ctx, tag, name, dir, baseDir); err != nil {
		return nil, err
	}
	if err := g.waitUntilUp(ctx); err != nil {
		return nil, fmt.Errorf("%w\nthe guest's console:\n%s", err, g.Console(context.WithoutCancel(ctx)))
	}
	g.BootTime = time.Since(start)
	return g, nil
}

// randomID is the instance ID and host name of a guest, new for each so that cloud-init never takes a guest for one that it
// has already set up.
func randomID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("vm: guest ID: %w", err)
	}
	return "t3-" + hex.EncodeToString(b), nil
}

func (g *Guest) waitUntilUp(ctx context.Context) error {
	deadline := time.Now().Add(bootTimeout)
	for {
		res, err := g.attempt(ctx)
		if err == nil && res.Exit == 0 {
			break
		}
		if state := g.c.State(context.WithoutCancel(ctx)); !strings.Contains(state, "status=running") {
			return fmt.Errorf("vm: the guest's container stopped before sshd answered: %s", state)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("vm: the guest is not up after %s: %s", bootTimeout, why(res, err))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("vm: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	// Exit 2 is "done, with a recoverable error", which a guest with no network for its optional modules reports. Only a run
	// that failed to apply the seed matters, and then the account would not have let us in.
	res, err := g.Exec(ctx, lab.Cmd{Argv: []string{"cloud-init", "status", "--wait"}})
	if err != nil || (res.Exit != 0 && res.Exit != 2) {
		return fmt.Errorf("vm: cloud-init did not finish: %s", why(res, err))
	}
	return nil
}

func why(res lab.Result, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("exit %d, %s", res.Exit, strings.TrimSpace(res.Combined()))
}

// SSH runs remote on the guest as user with the key file at key, against port 22, the sshd that the build under test
// configures. It returns ssh's exit status, 255 for a login that the guest refused, and an error only when ssh could not run
// at all.
func (g *Guest) SSH(ctx context.Context, key, user string, verbose bool, stdin []byte, remote string) (lab.Result, error) {
	return g.ssh(ctx, ForwardPort, key, user, verbose, stdin, remote)
}

func (g *Guest) ssh(ctx context.Context, port int, key, user string, verbose bool, stdin []byte, remote string) (lab.Result, error) {
	proxy := "docker exec -i " + g.c.Name + " nc 127.0.0.1 " + strconv.Itoa(port)
	args := append(fixture.SSHOptions(key, verbose), "-o", "ProxyCommand="+proxy, "-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout="+strconv.Itoa(connectTimeout), user+"@guest", remote)
	cmd := exec.CommandContext(ctx, "ssh", args...) //nolint:gosec // G204: the arguments are literals, a port and paths that the caller chose, each 1 argument
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := lab.Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.Exit = exit.ExitCode()
	default:
		return res, fmt.Errorf("vm: ssh: %w", err)
	}
	return res, nil
}

// attempt is 1 try of the harness account's login, which gives up after attemptTimeout and reports ssh's exit status 255
// as a result, because a guest that is not up yet is no failure.
func (g *Guest) attempt(ctx context.Context) (lab.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	return g.ssh(ctx, controlPort, g.key, Account, false, nil, remoteLine(lab.Cmd{Argv: []string{"true"}}))
}

// Exec runs cmd on the guest through sudo, as root or as the account that cmd names, and returns what it printed. A nonzero
// exit is a result, but exit 255 is ssh's own failure, since no command of the tests exits with it, so it is an error.
func (g *Guest) Exec(ctx context.Context, cmd lab.Cmd) (lab.Result, error) {
	res, err := g.ssh(ctx, controlPort, g.key, Account, false, cmd.Stdin, remoteLine(cmd))
	if err == nil && res.Exit == sshFailed {
		err = fmt.Errorf("vm: ssh to the guest failed: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return res, err
}

const sshFailed = 255

// remoteLine is the shell command line that runs cmd under sudo from the root directory. Each word is quoted, so no value
// is ever read as syntax.
func remoteLine(cmd lab.Cmd) string {
	words := []string{"sudo", "-n"}
	if cmd.User != "" {
		words = append(words, "-u", cmd.User)
	}
	words = append(words, "--")
	words = append(words, cmd.Argv...)
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return "cd / && " + strings.Join(quoted, " ")
}

// putScript writes stdin to the path in $1 with the mode in $2, making the directories above it. Root runs it, so the
// mode is exact whatever the umask.
const putScript = `mkdir -p -- "$(dirname -- "$1")" && cat >"$1" && chmod -- "$2" "$1"`

// Put writes files into the guest as root, making the directories above each.
func (g *Guest) Put(ctx context.Context, files ...lab.File) error {
	for _, f := range files {
		res, err := g.Exec(ctx, lab.Cmd{Stdin: f.Data, Argv: []string{"sh", "-c", putScript, "sh", f.Path, strconv.FormatInt(f.Mode, 8)}})
		switch {
		case err != nil:
			return fmt.Errorf("vm: put %s: %w", f.Path, err)
		case res.Exit != 0:
			return fmt.Errorf("vm: put %s: exit %d: %s", f.Path, res.Exit, strings.TrimSpace(res.Combined()))
		}
	}
	return nil
}

// Console is what the guest has printed on its serial console.
func (g *Guest) Console(ctx context.Context) string { return g.c.Logs(ctx) }

// Close stops the guest, removes its container and deletes its directory. It does both even when the first fails.
func (g *Guest) Close(ctx context.Context) error {
	var removed error
	if g.c != nil {
		removed = g.c.Remove(ctx)
	}
	return errors.Join(removed, os.RemoveAll(g.dir))
}

// HarnessKey is the path of the private key of the harness account, which the seed lets in on the harness's own sshd and
// which the guest's sshd, once the build under test has configured it, must refuse.
func (g *Guest) HarnessKey() string { return g.key }
