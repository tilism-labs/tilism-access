package secretstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const (
	credsProgram = "systemd-creds"
	// bindingName is the name that a credential is bound to, so that a blob made here does not decrypt under another name.
	bindingName = "tilism-access-key"
	// minCredsVersion is the first systemd whose `systemd-creds --user` encrypts under the user's own key.
	minCredsVersion = 256
	credsDeadline   = 10 * time.Second
	credsWaitDelay  = time.Second
	credsStderrCap  = 4096
)

// systemdCreds seals a key with `systemd-creds --user`. The key goes to the child on its stdin and the blob comes back
// on its stdout, so no key is on a command line or in a file.
type systemdCreds struct {
	// max caps the blob and the key: a child that prints more is killed.
	max      int
	deadline time.Duration
}

func newSystemdCreds(limit int) systemdCreds {
	return systemdCreds{max: limit, deadline: credsDeadline}
}

func (systemdCreds) Name() string { return nameSystemdCreds }

func (s systemdCreds) Seal(ctx context.Context, key []byte) ([]byte, error) {
	if err := checkSize("key", key, s.max); err != nil {
		return nil, err
	}
	return s.run(ctx, key, "--user", "encrypt", "--name="+bindingName, "-", "-")
}

func (s systemdCreds) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	if err := checkSize("sealed key", sealed, s.max); err != nil {
		return nil, err
	}
	return s.run(ctx, sealed, "--user", "decrypt", "--name="+bindingName, "-", "-")
}

func (s systemdCreds) probe(ctx context.Context) error {
	present, err := s.present(ctx)
	switch {
	case err != nil:
		return err
	case !present:
		return errAbsent
	}
	key, err := throwawayKey()
	if err != nil {
		return err
	}
	defer clear(key)
	return roundTrip(ctx, key, s.Seal, s.Open)
}

// present is whether systemd-creds is on PATH and is systemd 256 or later. An older one is absent, and a version line
// that does not parse is an error.
func (s systemdCreds) present(ctx context.Context) (bool, error) {
	if _, err := exec.LookPath(credsProgram); errors.Is(err, exec.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("looking for %s: %w", credsProgram, err)
	}
	out, err := s.run(ctx, nil, "--version")
	if err != nil {
		return false, err
	}
	first, _, _ := bytes.Cut(out, []byte("\n"))
	fields := strings.Fields(string(first))
	if len(fields) < 2 || fields[0] != "systemd" {
		return false, fmt.Errorf("the first line of its version is not \"systemd N\": %s", canon.Quote(first))
	}
	version, err := strconv.Atoi(fields[1])
	if err != nil {
		return false, fmt.Errorf("its systemd version is not a number: %s", canon.Quote([]byte(fields[1])))
	}
	return version >= minCredsVersion, nil
}

// run starts systemd-creds and returns what it printed, which the caller clears, and clears it itself on every error
// return, because it may be a key. It is never started for a ctx that is [signer.InProcess], because its environment comes
// from the process's own.
func (s systemdCreds) run(ctx context.Context, stdin []byte, argv ...string) ([]byte, error) {
	if signer.InProcess(ctx) {
		return nil, fmt.Errorf("%s is not started for a call into the app, whose environment is the request's and not the process's", credsProgram)
	}
	ctx, cancel := context.WithTimeout(ctx, s.deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, credsProgram, argv...) //nolint:gosec // G204: a fixed program with fixed arguments
	cmd.Env = childEnv(os.Environ())
	cmd.Stdin = bytes.NewReader(stdin)
	out, errText := capped.New(s.max), capped.New(credsStderrCap)
	cmd.Stdout, cmd.Stderr = killAtCap{out, cancel}, errText
	cmd.WaitDelay = credsWaitDelay
	err := cmd.Run()
	switch {
	case out.Truncated():
		clear(out.Bytes())
		return nil, fmt.Errorf("%s printed over %d bytes: %w", credsProgram, s.max, localstate.ErrTooLarge)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		clear(out.Bytes())
		return nil, fmt.Errorf("%s did not finish before its deadline (at most %s): %w", credsProgram, s.deadline, ctx.Err())
	case err != nil:
		clear(out.Bytes())
		first, _, _ := bytes.Cut(bytes.TrimSpace(errText.Bytes()), []byte("\n"))
		return nil, fmt.Errorf("%s failed (%w): %s", credsProgram, err, canon.Quote(first))
	case len(out.Bytes()) == 0:
		return nil, fmt.Errorf("%s printed nothing", credsProgram)
	}
	return out.Bytes(), nil
}

// childEnv is what [signer.OpenSSHEnv] keeps of environ, without an askpass program, and without LD_PRELOAD and every
// SYSTEMD_* variable.
func childEnv(environ []string) []string {
	return signer.OpenSSHEnv(slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == "SSH_ASKPASS" || name == "SSH_ASKPASS_REQUIRE"
	}))
}

// killAtCap ends the run as soon as the output is over its cap, so that a child that never stops printing is not read
// until the deadline.
type killAtCap struct {
	*capped.Writer
	stop context.CancelFunc
}

func (w killAtCap) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if w.Truncated() {
		w.stop()
	}
	return n, err
}
