package enrol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/client/scan"
)

var ErrNoCommand = errors.New("enrol: a session runs a command, and was given none")

// Session is the 1 runner of every ssh to a host after the probe. [OpenSession] trusts only 1 ed25519 key, in a known_hosts file
// of its own, so a command runs only on the host that presented it, and [OwnerConfig.Open] runs the owner's ssh config with the
// owner certificate.
type Session struct {
	cfg     ProbeConfig
	target  string
	key     ssh.PublicKey
	dir     string
	options []string
}

// OpenSession pins a session for target to key, which the caller took from a probe that [hosts.Hosts.Decide] accepted. It
// refuses a target that [scan.ValidTarget] does not take ([scan.ErrBadTarget]), a nil or non-ed25519 key
// ([hosts.ErrNotEd25519]), a port that p.checkPort refuses and a scratch directory that [ErrScratch] names, all before any
// ssh runs. The caller closes the session.
func OpenSession(p ProbeConfig, target string, key ssh.PublicKey) (*Session, error) {
	if !scan.ValidTarget(target) {
		return nil, fmt.Errorf("%w: %s", scan.ErrBadTarget, canon.Quote([]byte(target)))
	}
	if key == nil || key.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("%w: a session is pinned to 1 ssh-ed25519 key", hosts.ErrNotEd25519)
	}
	if err := p.checkPort(); err != nil {
		return nil, err
	}
	dir, err := makeScratch(p.Scratch, "tilism-session-")
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "pinned")
	if err := os.WriteFile(file, []byte("* "+string(ssh.MarshalAuthorizedKey(key))), 0o600); err != nil {
		return nil, errors.Join(fmt.Errorf("enrol: %w", err), os.RemoveAll(dir))
	}
	return &Session{cfg: p, target: target, key: key, dir: dir, options: pinnedOptions(file, "yes")}, nil
}

// Run runs remote on the host with stdin as its standard input and returns what it printed. An empty remote is
// [ErrNoCommand], because ssh would start the host's login shell for it.
func (s *Session) Run(ctx context.Context, remote string, stdin io.Reader, l ownerssh.Limits) ([]byte, error) {
	argv, err := s.argv(ctx, remote)
	if err != nil {
		return nil, err
	}
	return ownerssh.Run(ctx, argv, stdin, s.cfg.Environ, l)
}

// RunExit is [Session.Run] for a caller that reads what a failed command printed: it returns the output and the exit status,
// and an error only when ssh did not run it to its end. The pin and the refusal of an empty remote are Run's.
func (s *Session) RunExit(ctx context.Context, remote string, stdin io.Reader, l ownerssh.Limits) (ownerssh.Result, error) {
	argv, err := s.argv(ctx, remote)
	if err != nil {
		return ownerssh.Result{}, err
	}
	return ownerssh.RunExit(ctx, argv, stdin, s.cfg.Environ, l)
}

// argv is the ssh command line that runs remote on the pinned host, and [ErrNoCommand] for an empty remote. The `ssh -G` answer
// is not kept, because it is the answer for the ssh that PATH finds now, and a stale answer could fail a line that must turn
// the option off.
func (s *Session) argv(ctx context.Context, remote string) ([]string, error) {
	if remote == "" {
		return nil, ErrNoCommand
	}
	return sshArgv(ctx, s.cfg, s.options, s.target, remote), nil
}

// Close removes the session's directory, and does nothing for a session that has none.
func (s *Session) Close() error {
	if s.dir == "" {
		return nil
	}
	if err := os.RemoveAll(s.dir); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	return nil
}
