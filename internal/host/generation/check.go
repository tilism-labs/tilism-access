package generation

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/krl"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
)

var (
	// ErrKRL is a key revocation list that could not be written, that does not read back as what the render revokes, that
	// ssh-keygen cannot load, or that answers a check the wrong way. sshd treats a list it cannot load as every key revoked,
	// so such a generation is never swapped in.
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
	execTimeout   = 30 * time.Second
	maxLoadErrors = 1 << 10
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

// check writes the KRL in dir and checks it, then runs `sshd -t` on the drop-in as it will be. A check never leaves a file
// of its own in dir.
func (c *checker) check(ctx context.Context, dir string) error {
	if err := c.checkKRL(ctx, dir); err != nil {
		return err
	}
	return c.sshdTest(ctx, dir)
}

// checkKRL writes the KRL in dir, reads it back, and has ssh-keygen load it and answer the render's checks. The Go
// reader is not OpenSSH's parser, so a list that it takes may still lock every key out or let a revoked key in.
func (c *checker) checkKRL(ctx context.Context, dir string) error {
	list := filepath.Join(dir, render.KRLFile)
	if err := c.writeKRL(list); err != nil {
		return err
	}
	if err := c.loadKRL(ctx, list); err != nil {
		return err
	}
	return c.probes(ctx, dir, list)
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

// writeKRL writes the render's list to path and reads it back with krl.Parse, so a list that dropped or added an entry
// on its way to the disk never goes live.
func (c *checker) writeKRL(path string) error {
	data, err := krl.Marshal(c.out.KRL)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKRL, err)
	}
	if err := c.run.WriteFile(path, data, render.FileMode); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	written, err := os.ReadFile(path) //nolint:gosec // G304: the file just written in the staged directory
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKRL, err)
	}
	read, err := krl.Parse(written)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrKRL, err)
	case !read.Equal(c.out.KRL):
		return fmt.Errorf("%w: the list as written does not revoke what the render revokes", ErrKRL)
	}
	return nil
}

// loadKRL has `ssh-keygen -Q -l` load the whole list at path with the parser that sshd loads it with, so a list that
// sshd would refuse never goes live, and the listing must show the hash of each key form that the render carried by
// fingerprint alone ([render.Output.KRLListed]). OpenSSH 8.2 exits 0 here without reading the list, which
// [RequireKRLListing] keeps off every host.
func (c *checker) loadKRL(ctx context.Context, path string) error {
	stderr := capped.New(maxLoadErrors)
	listed := newListingCheck(c.out.KRLListed)
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	if err := c.run.Run(runner.Cmd{Ctx: ctx, Name: "ssh-keygen", Args: []string{"-Q", "-l", "-f", path}, Stdout: listed, Stderr: stderr}); err != nil {
		return failure(ErrKRL, "load the list", stderr.Bytes(), err)
	}
	return listed.result()
}

const listingHash = "hash: SHA256:"

const maxListingLine = 1 << 10

type listingCheck struct {
	want []krl.KeyHash // in ascending order, as render gives them
	seen []bool
	line []byte
	skip bool
}

func newListingCheck(want []krl.KeyHash) *listingCheck {
	return &listingCheck{want: want, seen: make([]bool, len(want))}
}

func (l *listingCheck) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		end := bytes.IndexByte(p, '\n')
		if end < 0 {
			l.hold(p)
			break
		}
		l.hold(p[:end])
		if !l.skip {
			l.take(l.line)
		}
		l.line, l.skip, p = l.line[:0], false, p[end+1:]
	}
	return n, nil
}

func (l *listingCheck) hold(part []byte) {
	if l.skip || len(l.line)+len(part) > maxListingLine {
		l.line, l.skip = l.line[:0], true
		return
	}
	l.line = append(l.line, part...)
}

func (l *listingCheck) take(line []byte) {
	digits, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte(listingHash))
	var h krl.KeyHash
	if !ok || len(digits) != hex.EncodedLen(len(h)) {
		return
	}
	if _, err := hex.Decode(h[:], digits); err != nil {
		return
	}
	if i, found := slices.BinarySearchFunc(l.want, h, func(a, b krl.KeyHash) int { return bytes.Compare(a[:], b[:]) }); found {
		l.seen[i] = true
	}
}

// result is [ErrKRL], naming the first missing key by its fingerprint, when the listing did not show a hash of want, and
// nil otherwise.
func (l *listingCheck) result() error {
	missing := 0
	var first krl.KeyHash
	for i, seen := range l.seen {
		if !seen {
			if missing == 0 {
				first = l.want[i]
			}
			missing++
		}
	}
	if missing > 0 {
		return fmt.Errorf("%w: ssh-keygen's listing of the list does not show the key %s, which the render carried by its fingerprint alone (%d of %d such keys missing)",
			ErrKRL, first, missing, len(l.want))
	}
	return nil
}

// probes holds each `ssh-keygen -Q` answer to the render's: a revoked key must be reported revoked and the control key
// must not. ssh-keygen loads each key as sshd does, so a key that it cannot load, or whose hash is not the one that the
// list holds, fails here.
func (c *checker) probes(ctx context.Context, dir, list string) error {
	for batch := range slices.Chunk(c.out.KRLChecks, runner.MaxKRLQuery) {
		keys := make([][]byte, len(batch))
		for i, k := range batch {
			keys[i] = ssh.MarshalAuthorizedKey(k.Key)
		}
		err := c.store.withKeyFiles(dir, keys, func(paths []string) error {
			out, err := c.combined(ctx, "ssh-keygen", append([]string{"-Q", "-f", list}, paths...)...)
			return answers(batch, paths, out, err)
		})
		if err != nil {
			return err
		}
	}
	return nil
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
			return fmt.Errorf("%w: the list says %s for the key %s, which it must say %s for", ErrKRL, canon.Quote([]byte(got)), krl.HashOf(k.Key), want)
		}
	}
	return nil
}
