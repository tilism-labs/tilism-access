package generation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
)

var (
	// ErrKRL is a key revocation list that could not be built, that sshd's own tool cannot read, or that answers a check
	// the wrong way. sshd treats a list it cannot load as every key revoked, so such a generation is never swapped in.
	ErrKRL = errors.New("generation: the key revocation list fails its check")
	// ErrSshdConfig is a drop-in that `sshd -t` refuses, or a main sshd_config that the check cannot judge it in.
	ErrSshdConfig = errors.New("generation: sshd refuses the configuration")
	// ErrSshdRefused is an ErrSshdConfig that `sshd -t` itself gave by exiting non-zero, and not one that the check could
	// not reach a verdict on. Only the first is a document that sshd refused, which a host that is rolled back never applies
	// again.
	ErrSshdRefused = fmt.Errorf("%w", ErrSshdConfig)
)

const (
	// checkPrefix starts the name of each file that a check writes in the staged directory, as the runner's pin for
	// `sshd -t -f` requires. A generation never keeps one.
	checkPrefix = runner.CheckFilePrefix
	keyFilesDir = checkPrefix + "keys"
	// execTimeout bounds each program a check or a reload runs. They use no network, so a slow one is stuck.
	execTimeout = 30 * time.Second
	// maxListingLine is the longest line of `ssh-keygen -Q -l` that is read. A line the check looks for is no longer
	// than `id: ` and an ID of names.MaxCertID bytes, or a CA's header of about 100 bytes.
	maxListingLine   = 1 << 10
	maxListingErrors = 1 << 10
)

type Runner interface {
	Combined(runner.Cmd) ([]byte, error)
	Output(runner.Cmd) ([]byte, error)
	Run(runner.Cmd) error
	WriteFile(path string, data []byte, mode os.FileMode) error
	WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (string, error)
	Remove(path string) error
	Symlink(target, link string) error
}

type checker struct {
	run   Runner
	store *Store
	out   render.Output
	live  string
	sshd  sshdconf.Reader
	// lockout runs the lockout checks on the candidate config that `sshd -t` accepted, and is nil for no checks. It
	// refuses only when widening.
	lockout  func(ctx context.Context, config string, dropIn []byte) (dangers []string, err error)
	widening bool
	skipped  string
	dangers  []string
}

// check builds the KRL in dir and checks it, then runs `sshd -t` on the drop-in as it will be. A check never leaves a
// file of its own in dir.
func (c *checker) check(ctx context.Context, dir string) error {
	krl := filepath.Join(dir, render.KRLFile)
	if err := c.buildKRL(ctx, dir, krl); err != nil {
		return err
	}
	if err := c.probes(ctx, dir, krl); err != nil {
		return err
	}
	if err := c.listing(ctx, krl); err != nil {
		return err
	}
	return c.sshdTest(ctx, dir)
}

func (c *checker) combined(ctx context.Context, name string, args ...string) ([]byte, error) {
	return combined(ctx, c.run, name, args...)
}

func combined(ctx context.Context, run Runner, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	return run.Combined(runner.Cmd{Ctx: ctx, Name: name, Args: args})
}

// withFile writes data to a file of its own in dir, gives its path to use, and removes it. dir passed rootowned, so
// ssh-keygen and sshd read only what a check just wrote.
func (c *checker) withFile(dir string, data []byte, use func(path string) error) error {
	p, err := c.run.WriteTemp(dir, checkPrefix, data, 0o600)
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	err = use(p)
	if rerr := c.run.Remove(p); rerr != nil {
		err = errors.Join(err, fmt.Errorf("generation: %w", rerr))
	}
	return err
}

// failure is what a program said, clipped because a program can echo what it was given, and err.
func failure(sentinel error, what string, out []byte, err error) error {
	said := canon.Quote(bytes.TrimSpace(out))
	if err == nil {
		return fmt.Errorf("%w: %s: %s", sentinel, what, said)
	}
	return fmt.Errorf("%w: %s: %w: %s", sentinel, what, err, said)
}

// buildKRL makes the list with 1 ssh-keygen run for each pass of the render, then writes it again through the runner,
// because ssh-keygen leaves it under root's umask and unsynced.
func (c *checker) buildKRL(ctx context.Context, dir, krl string) error {
	version := strconv.FormatUint(c.out.KRL.Version, 10)
	for i, p := range c.out.KRL.Passes {
		err := c.withFile(dir, p.Spec, func(spec string) error {
			if i == 0 {
				return c.keygen(ctx, "build the list", "-k", "-f", krl, "-z", version, spec)
			}
			return c.withFile(dir, p.CA, func(ca string) error {
				return c.keygen(ctx, "add the entries of a CA", "-k", "-u", "-f", krl, "-s", ca, "-z", version, spec)
			})
		})
		if err != nil {
			return err
		}
	}
	built, err := os.ReadFile(krl) //nolint:gosec // G304: the file ssh-keygen just made in the staged directory
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKRL, err)
	}
	if err := c.run.WriteFile(krl, built, render.FileMode); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}

func (c *checker) keygen(ctx context.Context, what string, args ...string) error {
	if out, err := c.combined(ctx, "ssh-keygen", args...); err != nil {
		return failure(ErrKRL, what, out, err)
	}
	return nil
}

// probes holds each `ssh-keygen -Q` answer to the render's: a revoked key must be reported revoked and the control key
// must not, so a list that loads and revokes everything fails like one that does not load.
func (c *checker) probes(ctx context.Context, dir, krl string) error {
	for batch := range slices.Chunk(c.out.KRL.Checks, runner.MaxKRLQuery) {
		keys := make([][]byte, len(batch))
		for i, k := range batch {
			keys[i] = k.Key
		}
		err := c.store.withKeyFiles(dir, keys, func(paths []string) error {
			out, err := c.combined(ctx, "ssh-keygen", append([]string{"-Q", "-f", krl}, paths...)...)
			return answers(batch, paths, out, err)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// verdicts is what 1 `ssh-keygen -Q -f <KRL> <file>...` said of each file, `ok` or `REVOKED`, by the file's path. It exits
// 1 when it printed a REVOKED, and any other exit is a list it could not read. The store's paths hold no space, so the
// first " (" ends the file's name.
func verdicts(out []byte, err error) (map[string]string, error) {
	if code, exited := runner.ExitCode(err); err != nil && (!exited || code != 1) {
		return nil, failure(ErrKRL, "ask the list about its keys", out, err)
	}
	said := map[string]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		for _, verdict := range []string{"ok", "REVOKED"} {
			if head, found := strings.CutSuffix(line, ": "+verdict); found {
				file, _, _ := strings.Cut(head, " (")
				said[file] = verdict
			}
		}
	}
	return said, nil
}

// answers holds the output of 1 `ssh-keygen -Q -f <KRL> <file>...` to what the render wants of each key.
func answers(batch []render.KRLCheck, paths []string, out []byte, err error) error {
	said, err := verdicts(out, err)
	if err != nil {
		return err
	}
	for i, k := range batch {
		want := "ok"
		if k.Revoked {
			want = "REVOKED"
		}
		if got := said[paths[i]]; got != want {
			return fmt.Errorf("%w: the list says %s for a key that it must say %s for (key %d of %d)", ErrKRL, canon.Quote([]byte(got)), want, i+1, len(batch))
		}
	}
	return nil
}
