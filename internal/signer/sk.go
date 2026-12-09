package signer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tty"
)

// skSigner signs with a non-resident FIDO2 security key through a private, short-lived ssh-agent, so Sign works for raw
// data as well as for an SSHSIG. When the command's context ends, ssh-agent is killed and the call returns within
// waitDelay.
type skSigner struct {
	ctx context.Context
	cfg Config
	pub ssh.PublicKey
}

// loadSK reads the public half beside the handle. No hardware is needed until the first Sign.
func loadSK(ctx context.Context, c Config) (ssh.Signer, error) {
	if c.Path == "" {
		return nil, errors.New("signer: sk key has no handle path")
	}
	b, err := os.ReadFile(c.Path + ".pub")
	if err != nil {
		return nil, fmt.Errorf("signer: sk: %w", err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, fmt.Errorf("signer: sk: %s.pub: %w", c.Path, err)
	}
	if !names.FIDOKey.Allows(pk) {
		return nil, fmt.Errorf("signer: sk: %s.pub is a %s key, not a FIDO sk key", c.Path, pk.Type())
	}
	return &skSigner{ctx: ctx, cfg: c, pub: pk}, nil
}

func (s *skSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *skSigner) bin(name string) string {
	if s.cfg.BinDir != "" {
		return filepath.Join(s.cfg.BinDir, name)
	}
	return name
}

// provider is the provider library with symlinks resolved, because ssh-agent matches its -P allowlist against the
// resolved path and refuses a provider given through a symlink as "not allowed".
func (s *skSigner) provider() string {
	if s.cfg.Provider == "" {
		return ""
	}
	if p, err := filepath.EvalSymlinks(s.cfg.Provider); err == nil {
		return p
	}
	return s.cfg.Provider
}

// askpassEnv makes ssh-add never wait on a prompt nobody can answer: with a terminal it asks there, and without one it
// asks the SSH_ASKPASS program when there is one and fails at once when there is not.
func askpassEnv(interactive bool, getenv func(string) string) []string {
	switch {
	case interactive || getenv("SSH_ASKPASS_REQUIRE") != "":
		return nil
	case passphraseSource(interactive, getenv) == fromAskpass:
		return []string{"SSH_ASKPASS_REQUIRE=force"}
	}
	return []string{"SSH_ASKPASS_REQUIRE=never"}
}

// runAdd sends ssh-add's stderr to the terminal as well as into the error, because its passphrase and touch prompts are
// written there. It is the owner's own OpenSSH, so it is not escaped as a helper's is.
func (s *skSigner) runAdd(sock string) error {
	add := exec.CommandContext(s.ctx, s.bin("ssh-add"), s.cfg.Path) //nolint:gosec // G204: the OpenSSH directory and the handle are the owner's own configuration
	add.WaitDelay = waitDelay
	interactive := tty.IsTerminal(os.Stdin)
	extra := []string{"SSH_AUTH_SOCK=" + sock}
	if p := s.provider(); p != "" {
		extra = append(extra, "SSH_SK_PROVIDER="+p)
	}
	add.Env = OpenSSHEnv(os.Environ(), append(extra, askpassEnv(interactive, os.Getenv)...)...)
	if interactive {
		add.Stdin = os.Stdin
	}
	stderr := &capture{limit: stderrCap}
	add.Stderr = io.MultiWriter(stderr, os.Stderr)
	err := add.Run()
	if s.ctx.Err() != nil {
		return fmt.Errorf("signer: sk: ssh-add: %w", s.ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("%w: ssh-add: %w: %s", ErrHelper, err, stderr.quoted())
	}
	return nil
}

// agentErr is how a failure of the private agent reads. When the command's context has ended the agent was killed and
// the caller would see an EOF, so the context's error is returned instead.
func (s *skSigner) agentErr(err error) error {
	if s.ctx.Err() != nil {
		err = s.ctx.Err()
	}
	return fmt.Errorf("signer: sk: %w", err)
}

// Sign signs data with the key, which the user has to touch. It does not verify the signature: [sshsig.Assemble] verifies
// the SSHSIG that [sshsig.Sign] builds from it.
func (s *skSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	dir, err := os.MkdirTemp("", "tilism-sk-")
	if err != nil {
		return nil, fmt.Errorf("signer: sk: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "agent.sock")
	agentArgs := []string{"-D", "-a", sock}
	if p := s.provider(); p != "" {
		agentArgs = append(agentArgs, "-P", p)
	}
	agentCtx, stop := context.WithCancel(s.ctx)
	ag := exec.CommandContext(agentCtx, s.bin("ssh-agent"), agentArgs...) //nolint:gosec // G204: the OpenSSH directory and the provider are the owner's own configuration
	ag.WaitDelay = waitDelay
	ag.Env = OpenSSHEnv(os.Environ())
	agErr := &capture{limit: stderrCap}
	ag.Stderr = io.MultiWriter(agErr, os.Stderr)
	if err := ag.Start(); err != nil {
		stop()
		return nil, fmt.Errorf("%w: start ssh-agent: %w", ErrHelper, err)
	}
	defer func() { stop(); _ = ag.Wait() }()
	conn, err := s.dialAgent(sock)
	if err != nil {
		return nil, fmt.Errorf("%w: ssh-agent did not start: %w: %s", ErrHelper, err, agErr.quoted())
	}
	defer func() { _ = conn.Close() }()
	if err := s.runAdd(sock); err != nil {
		return nil, err
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		return nil, s.agentErr(err)
	}
	for _, sg := range signers {
		if bytes.Equal(sg.PublicKey().Marshal(), s.pub.Marshal()) {
			sig, err := sg.Sign(nil, data)
			if err != nil {
				return nil, s.agentErr(err)
			}
			return sig, nil
		}
	}
	return nil, fmt.Errorf("signer: sk: the agent did not offer the key of %s", s.cfg.Path)
}

func (s *skSigner) dialAgent(sock string) (net.Conn, error) {
	var d net.Dialer
	var err error
	for range 100 {
		var conn net.Conn
		if conn, err = d.DialContext(s.ctx, "unix", sock); err == nil {
			return conn, nil
		}
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil, err
}
