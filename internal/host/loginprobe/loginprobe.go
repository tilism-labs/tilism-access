// Package loginprobe is the lockout guard that runs after a swap: sshd refuses every public-key login when its KRL cannot
// be read or is invalid, so apply logs in to a throwaway sshd with the live KRL. A login refused there and accepted without
// the KRL is a swap the caller undoes, and ErrInconclusive never undoes anything.
package loginprobe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/scratch"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var (
	// ErrRefused is the conclusive failure: under the KRL, sshd refuses the probe key's public-key authentication, and
	// it accepts the login without the KRL.
	ErrRefused = errors.New("loginprobe: sshd refuses a public-key login under the KRL")
	// ErrInconclusive is every other failure, such as a probe that could not run, a broken connection or a login that
	// fails without the KRL as well. A caller must not take it for a pass and must not revert on it.
	ErrInconclusive = errors.New("loginprobe: the probe could not tell")
)

const (
	// noMethodsLeft ends the error that x/crypto/ssh returns when the server answered each method it tried with a failure.
	// The library has no type for it, and a transport error is returned without this text.
	noMethodsLeft = "no supported methods remain"
	timeout       = 15 * time.Second
	stderrCap     = 4 << 10
)

type Runner interface {
	Output(runner.Cmd) ([]byte, error)
	Start(runner.Cmd) (runner.Proc, error)
	WriteFile(path string, data []byte, mode os.FileMode) error
}

// Probe logs in to a throwaway sshd that has krl, the path of the live KRL, for its RevokedKeys, and returns nil when sshd
// accepts the login. It returns ErrRefused when sshd refuses the login under krl and accepts it without, and ErrInconclusive
// otherwise.
func Probe(ctx context.Context, run Runner, storeDir, krl, sshdConfig string) error {
	usePAM, err := knowsUsePAM(ctx, run, sshdConfig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInconclusive, err)
	}
	refused, err := attempt(ctx, run, storeDir, krl, usePAM)
	if err == nil {
		return nil
	}
	if !refused {
		return fmt.Errorf("%w: %w", ErrInconclusive, err)
	}
	// A login that sshd refuses under the KRL must work without it, or the KRL is not what fails.
	if _, again := attempt(ctx, run, storeDir, "", usePAM); again != nil {
		return fmt.Errorf("%w: the login fails without the KRL as well: %w", ErrInconclusive, again)
	}
	return fmt.Errorf("%w: %w", ErrRefused, err)
}

// knowsUsePAM is whether this sshd has the UsePAM option, which `sshd -T` prints only for a build with PAM. An sshd
// built without PAM refuses the option on its command line, so the probe passes it only to one that lists it.
func knowsUsePAM(ctx context.Context, run Runner, sshdConfig string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run.Output(runner.Cmd{Ctx: ctx, Name: "sshd", Args: []string{"-T", "-f", sshdConfig, "-C", "user=" + names.ProbeAccount + ",host=localhost,addr=127.0.0.1"}})
	if err != nil {
		return false, fmt.Errorf("loginprobe: sshd -T: %w", err)
	}
	_, ok := sshdconf.Settings(out)["usepam"]
	return ok, nil
}

// attempt runs 1 probe sshd, with RevokedKeys=krl unless krl is empty. refused is whether sshd answered the probe key's
// public-key authentication with a refusal, which is the only failure that says anything about the KRL.
func attempt(ctx context.Context, run Runner, storeDir, krl string, usePAM bool) (refused bool, err error) {
	dir, err := scratch.Traversable(storeDir, "probe-")
	if err != nil {
		return false, err
	}
	// A directory that cannot be removed is swept later, and must not turn the verdict into another.
	defer func() { _ = scratch.Remove(storeDir, dir) }()
	host, client, err := writeKeys(run, dir)
	if err != nil {
		return false, err
	}
	args := []string{"-i", "-e", "-f", os.DevNull,
		"-o", "HostKey=" + filepath.Join(dir, "hostkey"), "-o", "AuthorizedKeysFile=" + filepath.Join(dir, "authorized"),
		"-o", "PidFile=none", "-o", "StrictModes=no", "-o", "AllowUsers=" + names.ProbeAccount,
		"-o", "AuthenticationMethods=publickey", "-o", "PubkeyAuthentication=yes"}
	if usePAM {
		args = append(args, "-o", "UsePAM=no")
	}
	if krl != "" {
		args = append(args, "-o", "RevokedKeys="+krl)
	}
	child, conn, err := socketpair()
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	stderr := capped.New(stderrCap)
	proc, err := run.Start(runner.Cmd{Ctx: ctx, Name: "sshd", Args: args, Stdin: child, Stdout: child, Stderr: stderr})
	_ = child.Close()
	if err != nil {
		return false, err
	}
	defer func() { _ = proc.Kill(); _ = proc.Wait() }()
	if refused, err = login(ctx, conn, host, client); err != nil {
		err = fmt.Errorf("%w: sshd said %s", err, canon.Quote(stderr.Bytes()))
	}
	return refused, err
}

// writeKeys makes the probe's host key and client key and writes the host key and the client's public half where sshd reads
// them. The private halves are never written for anything but sshd's own use: the client key stays in memory.
func writeKeys(run Runner, dir string) (host ssh.PublicKey, client ssh.Signer, err error) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(hostPriv, "tlmaccess-probe")
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	client, err = ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	if err := run.WriteFile(filepath.Join(dir, "hostkey"), pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	if err := run.WriteFile(filepath.Join(dir, "authorized"), ssh.MarshalAuthorizedKey(client.PublicKey()), 0o644); err != nil { // the account that sshd drops to reads it
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	return hostSigner.PublicKey(), client, nil
}

// socketpair is the one connection of a probe: child is sshd's end, its stdin and stdout, and conn is ours. This is the one
// place in apply's code that makes a socket, and the source guard of cmd/tlmaccess-apply names this file and function.
func socketpair() (child *os.File, conn net.Conn, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	mine := os.NewFile(uintptr(fds[1]), "probe-client")
	defer func() { _ = mine.Close() }()
	conn, err = net.FileConn(mine)
	if err != nil {
		_ = unix.Close(fds[0])
		return nil, nil, fmt.Errorf("loginprobe: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "probe-sshd"), conn, nil
}

// login authenticates with the probe's client key, and refused is true only when the server answered the public-key method
// with a failure and never with a partial success. Only the error's text tells this from a reset, since the library records
// an authentication that broke on the wire as a tried method too.
func login(ctx context.Context, conn net.Conn, host ssh.PublicKey, client ssh.Signer) (refused bool, err error) {
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return false, fmt.Errorf("loginprobe: %w", err)
	}
	var keyTried, partial bool
	cfg := &ssh.ClientConfig{
		User: names.ProbeAccount,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(client)},
		AuthCallback: func(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			keyTried, partial = slices.Contains(c.TriedMethods, "publickey"), len(c.PartialSuccessMethods) > 0
			return nil, nil
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), host.Marshal()) {
				return errors.New("the host key is not the probe's")
			}
			return nil
		},
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, "probe", cfg)
	if err != nil {
		return keyTried && !partial && strings.HasSuffix(err.Error(), noMethodsLeft), fmt.Errorf("loginprobe: %w", err)
	}
	_ = ssh.NewClient(c, chans, reqs).Close()
	return false, nil
}
