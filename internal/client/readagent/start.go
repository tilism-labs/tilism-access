package readagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/unixpeer"
	"github.com/tilism-labs/tlmaccess/internal/signer"
)

const (
	// sunPathSize is the room for a socket's path, with its closing NUL, on the smaller of darwin (104) and Linux (108). A
	// longer path can't be bound.
	sunPathSize = 104
	startWait   = 5 * time.Second
	callTimeout = 5 * time.Second
	// holderName is the program name that the holder is started under, because the Mac app's binary runs the CLI only when
	// started as tlmaccess.
	holderName = "tlmaccess"
)

var (
	// ErrNotRunning is a socket that no holder answers: there is none, or its process has gone and left the file.
	ErrNotRunning = errors.New("readagent: no holder is running")
	// ErrSocketDir is a socket directory that another user may reach or that is a link, so the socket in it could be
	// replaced by another user's.
	ErrSocketDir = errors.New("readagent: the socket directory is not private to you")
	// ErrAlreadyRunning is a socket that a holder answers, so [Start] left it alone and started nothing.
	ErrAlreadyRunning = errors.New("readagent: a holder is already running")
	// ErrNotTheHolder is a socket that is not a socket, or that answers with a key other than the one asked for.
	ErrNotTheHolder = errors.New("readagent: the socket is not the holder of that key")
)

// EndsAtLogout is whether a holder ends when its user logs out, and not when the machine stops; goos is runtime.GOOS. It is
// true on darwin and when the socket sits in the login session's directory, which logind removes at the user's last logout
// ([inSessionDir]).
func EndsAtLogout(getenv func(string) string, goos string) bool {
	return goos == "darwin" || inSessionDir(getenv)
}

// inSessionDir is whether the socket sits in $XDG_RUNTIME_DIR, which only an absolute path names. It settles the socket's
// directory ([SocketPath]) on every system, not how long the holder lasts ([EndsAtLogout]).
func inSessionDir(getenv func(string) string) bool { return filepath.IsAbs(getenv("XDG_RUNTIME_DIR")) }

// SocketPath is the socket of the holder of the read key pub, in $XDG_RUNTIME_DIR/tlmaccess when that is absolute and otherwise
// in ownerDir/run ([ErrSocketDir]), named from the key so that 2 owner state directories never share a holder. A nil pub or a
// path too long for a unix socket is refused before any bind.
func SocketPath(getenv func(string) string, ownerDir string, pub ssh.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("readagent: no key to name a holder by")
	}
	var dir string
	if inSessionDir(getenv) {
		dir = filepath.Join(getenv("XDG_RUNTIME_DIR"), "tlmaccess")
	} else {
		var err error
		if dir, err = ownerRunDir(ownerDir); err != nil {
			return "", err
		}
	}
	sum := sha256.Sum256(pub.Marshal())
	return socketIn(dir, "read-"+hex.EncodeToString(sum[:8])+".sock")
}

const loginSocketName = "login.sock"

// LoginSocketPath is ownerDir/run/login.sock, the socket of the holder of the owner's login key. It does not follow
// XDG_RUNTIME_DIR, because `tlmaccess ensure` under cron has no session directory and must find the socket that `tlmaccess login`
// made.
func LoginSocketPath(ownerDir string) (string, error) {
	dir, err := ownerRunDir(ownerDir)
	if err != nil {
		return "", err
	}
	return socketIn(dir, loginSocketName)
}

func ownerRunDir(ownerDir string) (string, error) {
	if !filepath.IsAbs(ownerDir) {
		return "", fmt.Errorf("readagent: the owner state directory %s is not an absolute path", canon.Quote([]byte(ownerDir)))
	}
	return filepath.Join(ownerDir, "run"), nil
}

// socketIn is the socket called name in dir, refused when its path is too long for a unix socket.
func socketIn(dir, name string) (string, error) {
	sock := filepath.Join(dir, name)
	if len(sock) >= sunPathSize {
		return "", fmt.Errorf("readagent: the socket path %s is %d bytes, and a unix socket takes at most %d. Give --state a shorter directory, or set XDG_RUNTIME_DIR to one", canon.Quote([]byte(sock)), len(sock), sunPathSize-1)
	}
	return sock, nil
}

// checkSocketDir refuses dir unless only this user may reach it, by [localstate.OpenPrivateDir], which refuses a link to a
// private directory too. A missing directory is returned as [fs.ErrNotExist].
func checkSocketDir(dir string) error {
	d, err := localstate.OpenPrivateDir(dir)
	switch {
	case errors.Is(err, localstate.ErrNotPrivateDir):
		return fmt.Errorf("%w: %w", ErrSocketDir, err)
	case err != nil:
		return fmt.Errorf("readagent: the socket directory: %w", err)
	}
	return d.Close()
}

// Dial returns the signer of the holder of pub, or [ErrNotRunning]. It takes the socket from [SocketPath] and refuses a
// socket that is not a socket (a link included) and a holder whose 1 key is not pub ([ErrNotTheHolder]), so it can't be made
// to sign with an admin key.
func Dial(ctx context.Context, getenv func(string) string, ownerDir string, pub ssh.PublicKey) (ssh.Signer, error) {
	sock, err := SocketPath(getenv, ownerDir, pub)
	if err != nil {
		return nil, err
	}
	return dial(ctx, sock, os.Geteuid(), pub)
}

// dial is [Dial] at sock, with the user peer that the holder's process must run as.
func dial(ctx context.Context, sock string, peer int, pub ssh.PublicKey) (ssh.Signer, error) {
	held, err := holds(ctx, sock, peer)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(held.Marshal(), pub.Marshal()) {
		return nil, fmt.Errorf("%w: the holder at %s holds another key", ErrNotTheHolder, canon.Quote([]byte(sock)))
	}
	return remote{sock: sock, peer: peer, pub: pub}, nil
}

// Holds is the 1 key of the holder at sock, for the login holder, whose key is not known until it is asked. It makes [Dial]'s
// checks, and is [ErrNotRunning] when nothing answers and [ErrNotTheHolder] for a socket that is not one or an agent that does
// not list exactly 1 key. It returns no signer, so that nothing outside the gate gets one.
func Holds(ctx context.Context, sock string) (ssh.PublicKey, error) {
	return holds(ctx, sock, os.Geteuid())
}

// holds is [Holds] for the user peer that the holder's process must run as. It is the 1 place that lists a holder, for
// [Holds] and [dial].
func holds(ctx context.Context, sock string, peer int) (ssh.PublicKey, error) {
	if err := privateSocket(sock); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrNotRunning, err)
	} else if err != nil {
		return nil, err
	}
	var held []*agent.Key
	if err := (remote{sock: sock, peer: peer}).call(ctx, func(a agent.Agent) error {
		var err error
		held, err = a.List()
		return err
	}); err != nil {
		return nil, err
	}
	if len(held) != 1 {
		return nil, fmt.Errorf("%w: the holder at %s lists %d keys, and a holder holds 1", ErrNotTheHolder, canon.Quote([]byte(sock)), len(held))
	}
	pub, err := ssh.ParsePublicKey(held[0].Blob)
	if err != nil {
		return nil, fmt.Errorf("%w: the holder at %s lists a key that does not parse", ErrNotTheHolder, canon.Quote([]byte(sock)))
	}
	return pub, nil
}

// Retire removes the socket at sock, which ends its holder within [watchEvery]. It removes only a socket in a directory that is
// private to this user ([checkSocketDir]) and leaves any other file ([ErrNotTheHolder]), and a socket that is already gone is
// no error.
func Retire(sock string) error {
	switch err := privateSocket(sock); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	if err := os.Remove(sock); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("readagent: %w", err)
	}
	return nil
}

const (
	// endWait is 3 of the holder's looks at its socket ([watchEvery]), so a holder whose socket went just after a look has
	// seen it gone by the next.
	endWait = 3 * watchEvery
	endPoll = 50 * time.Millisecond
)

// AwaitEnd returns once no holder answers at sock ([ErrNotRunning]), so that a caller that took the socket's path away knows the holder has
// stopped serving before it reports. A holder that still answers after [endWait] is an error, and so is a socket directory that is not private
// to this user ([ErrSocketDir]).
func AwaitEnd(ctx context.Context, sock string) error {
	ctx, cancel := context.WithTimeout(ctx, endWait)
	defer cancel()
	tick := time.NewTicker(endPoll)
	defer tick.Stop()
	for {
		_, err := Holds(ctx, sock)
		switch {
		case errors.Is(err, ErrNotRunning):
			return nil
		case errors.Is(err, ErrSocketDir):
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("readagent: the holder at %s still answered when the wait for its end stopped: %w", canon.Quote([]byte(sock)), ctx.Err())
		case <-tick.C:
		}
	}
}

// privateSocket refuses sock unless it is a socket, and not a link, in a directory that only this user may reach. A missing
// directory or socket matches [fs.ErrNotExist] with [errors.Is], and a file that is not a socket is [ErrNotTheHolder].
func privateSocket(sock string) error {
	if err := checkSocketDir(filepath.Dir(sock)); err != nil {
		return err
	}
	switch fi, err := os.Lstat(sock); {
	case err != nil:
		return fmt.Errorf("readagent: %w", err)
	case fi.Mode().Type() != fs.ModeSocket:
		return fmt.Errorf("%w: %s is not a socket", ErrNotTheHolder, canon.Quote([]byte(sock)))
	}
	return nil
}

type remote struct {
	sock string
	peer int
	pub  ssh.PublicKey
}

func (r remote) PublicKey() ssh.PublicKey { return r.pub }

func (r remote) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	var sig *ssh.Signature
	err := r.call(context.Background(), func(a agent.Agent) error {
		var err error
		sig, err = a.Sign(r.pub, data)
		return err
	})
	return sig, err
}

// call runs fn on 1 connection to the holder, used only after [unixpeer.Check]. It ends at callTimeout, so a holder that
// does not answer costs that and no more.
func (r remote) call(ctx context.Context, fn func(agent.Agent) error) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", r.sock)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w: %w", ErrNotRunning, err)
	case err != nil:
		return fmt.Errorf("readagent: %w", err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return fmt.Errorf("readagent: dialing a unix socket gave a %T", c)
	}
	defer func() { _ = uc.Close() }()
	if err := unixpeer.Check(uc, r.peer); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := uc.SetDeadline(deadline); err != nil {
		return fmt.Errorf("readagent: %w", err)
	}
	return fn(agent.NewClient(uc))
}

// Start launches the read key's holder at the socket that [SocketPath] makes from getenv, ownerDir and pub, so that the
// launch and [Dial] can't disagree, and returns once it answers with pub. The key reaches it only on an inherited pipe, and
// Start binds the socket itself so that no one can take the name first. A socket that answers is [ErrAlreadyRunning].
func Start(ctx context.Context, exe string, getenv func(string) string, ownerDir string, pub ssh.PublicKey, key []byte) error {
	sock, err := SocketPath(getenv, ownerDir, pub)
	if err != nil {
		return err
	}
	return StartAt(ctx, exe, "read-agent", sock, pub, key)
}

// StartAt is [Start] for the holder that the tlmaccess command command runs, at sock, which the caller takes from [SocketPath] or
// [LoginSocketPath]. A nil pub and a call into the app ([signer.InProcess]), where exe would be the app's own binary, are
// refused before anything is made or run.
func StartAt(ctx context.Context, exe, command, sock string, pub ssh.PublicKey, key []byte) error {
	switch {
	case pub == nil:
		return errors.New("readagent: no key to wait for")
	case signer.InProcess(ctx):
		return errors.New("readagent: a call into the app starts no holder, because the program that it would start is the app")
	}
	if !filepath.IsAbs(exe) {
		return fmt.Errorf("readagent: the holder's program %s is not an absolute path", canon.Quote([]byte(exe)))
	}
	dir := filepath.Dir(sock)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("readagent: the socket directory: %w", err)
	}
	if err := checkSocketDir(dir); err != nil {
		return err
	}
	l, err := bind(ctx, sock)
	if err != nil {
		return err
	}
	cmd, err := launch(ctx, exe, command, sock, l, key)
	if err != nil {
		_ = l.Close()
		return err
	}
	l.SetUnlinkOnClose(false) // the holder serves the socket, so closing this copy must leave it
	_ = l.Close()
	ctx, cancel := context.WithTimeout(ctx, startWait)
	defer cancel()
	if _, err := dial(ctx, sock, os.Geteuid(), pub); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("readagent: the holder did not answer: %w", err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// bind listens at sock. A socket there that refuses a connection is a gone holder's and is removed once.
func bind(ctx context.Context, sock string) (*net.UnixListener, error) {
	addr := &net.UnixAddr{Name: sock, Net: "unix"}
	l, err := net.ListenUnix("unix", addr)
	if !errors.Is(err, syscall.EADDRINUSE) {
		return l, err
	}
	fi, err := os.Lstat(sock)
	switch {
	case err != nil:
		return nil, fmt.Errorf("readagent: %w", err)
	case fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("readagent: %s is not a socket, and is left alone", canon.Quote([]byte(sock)))
	}
	r := remote{sock: sock, peer: os.Geteuid()}
	switch err := r.call(ctx, func(agent.Agent) error { return nil }); {
	case err == nil:
		return nil, fmt.Errorf("%w at %s", ErrAlreadyRunning, canon.Quote([]byte(sock)))
	case !errors.Is(err, ErrNotRunning):
		return nil, err
	}
	if err := os.Remove(sock); err != nil {
		return nil, fmt.Errorf("readagent: %w", err)
	}
	return net.ListenUnix("unix", addr)
}

// launch starts exe as the holder under the name command, with the listening socket l, and writes key to its pipe. The environment is empty, and the holder
// gets its own session so the terminal's hangup does not reach it.
func launch(ctx context.Context, exe, command, sock string, l *net.UnixListener, key []byte) (*exec.Cmd, error) {
	lf, err := l.File()
	if err != nil {
		return nil, fmt.Errorf("readagent: %w", err)
	}
	defer func() { _ = lf.Close() }()
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("readagent: %w", err)
	}
	defer func() { _ = r.Close() }()
	// The holder outlives the command that starts it, so the context that Start gets must not end it. Start kills the holder
	// itself when it fails.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), exe)
	cmd.Args = []string{holderName, command, "--socket", sock}
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{r, lf} // fds 3 and 4
	if err := cmd.Start(); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("readagent: start the holder: %w", err)
	}
	if err := writeKey(w, key); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	return cmd, nil
}

func writeKey(w *os.File, key []byte) error {
	if err := w.SetWriteDeadline(time.Now().Add(callTimeout)); err != nil {
		_ = w.Close()
		return fmt.Errorf("readagent: %w", err)
	}
	_, err := w.Write(key)
	if err = errors.Join(err, w.Close()); err != nil {
		return fmt.Errorf("readagent: give the holder its key: %w", err)
	}
	return nil
}
