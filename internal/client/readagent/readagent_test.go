package readagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/unixpeer"
)

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ra") //nolint:usetesting // t.TempDir() names the directory after the test, which can pass the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, marshalKey(t, priv)
}

func serveIn(t *testing.T, s ssh.Signer, uid int, poll time.Duration) (string, <-chan error) {
	t.Helper()
	sock := filepath.Join(shortDir(t), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	var running sync.WaitGroup
	running.Go(func() { result <- serve(t.Context(), l, s, sock, uid, poll) })
	t.Cleanup(running.Wait)
	return sock, result
}

func connect(t *testing.T, sock string) agent.ExtendedAgent {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return agent.NewClient(c)
}

func TestReadAgentRefusesToAddAKey(t *testing.T) {
	held, _ := newKey(t)
	other, _ := newKey(t)
	sock, _ := serveIn(t, held, os.Geteuid(), time.Hour)
	for _, tc := range []struct {
		name string
		do   func(agent.ExtendedAgent) error
	}{
		{"add a key", func(a agent.ExtendedAgent) error {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return a.Add(agent.AddedKey{PrivateKey: priv})
		}},
		{"remove its key", func(a agent.ExtendedAgent) error { return a.Remove(held.PublicKey()) }},
		{"remove every key", func(a agent.ExtendedAgent) error { return a.RemoveAll() }},
		{"lock", func(a agent.ExtendedAgent) error { return a.Lock([]byte("x")) }},
		{"sign with another key", func(a agent.ExtendedAgent) error {
			_, err := a.Sign(other.PublicKey(), []byte("data"))
			return err
		}},
		{"an extension", func(a agent.ExtendedAgent) error {
			_, err := a.Extension("query", nil)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.do(connect(t, sock)); err == nil {
				t.Fatal("the holder answered a request that it must refuse")
			}
		})
	}
	listed, err := connect(t, sock).List()
	if err != nil || len(listed) != 1 || string(listed[0].Blob) != string(held.PublicKey().Marshal()) {
		t.Fatalf("List = %v, %v, want the holder's 1 key", listed, err)
	}
}

func TestReadAgentServesOnlyItsOwnUser(t *testing.T) {
	me := os.Geteuid()
	for _, tc := range []struct {
		name              string
		serveUID, dialUID int
		answered          bool
		wrongPeer         bool
	}{
		{"its own user", me, me, true, false},
		{"a peer of another uid", me + 1, me, false, false},
		{"a holder of another uid", me, me + 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newKey(t)
			sock, _ := serveIn(t, s, tc.serveUID, time.Hour)
			_, err := dial(t.Context(), sock, tc.dialUID, s.PublicKey())
			if answered := err == nil; answered != tc.answered || errors.Is(err, unixpeer.ErrWrongPeer) != tc.wrongPeer {
				t.Fatalf("dial = %v, want answered %v, wrong peer %v", err, tc.answered, tc.wrongPeer)
			}
		})
	}
}

func serveKeyring(t *testing.T, privs ...ed25519.PrivateKey) string {
	t.Helper()
	ring := agent.NewKeyring()
	for _, priv := range privs {
		if err := ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(shortDir(t), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	running.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			running.Go(func() {
				defer func() { _ = c.Close() }()
				_ = agent.ServeAgent(ring, c)
			})
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		running.Wait()
	})
	return sock
}

func TestDialDialsOnlyTheHolderOfTheKeyItIsGiven(t *testing.T) {
	held, _ := newKey(t)
	other, _ := newKey(t)
	sock, _ := serveIn(t, held, os.Geteuid(), time.Hour)
	_, heldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	heldFirst, err := ssh.NewSignerFromKey(heldPriv)
	if err != nil {
		t.Fatal(err)
	}
	twoKeys := serveKeyring(t, heldPriv, otherPriv)
	link := filepath.Join(shortDir(t), "l")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		sock string
		pub  ssh.PublicKey
		ok   bool
	}{
		{"the holder of the key", sock, held.PublicKey(), true},
		{"a holder that lists another key", sock, other.PublicKey(), false},
		{"an agent that lists 2 keys, the first the key's", twoKeys, heldFirst.PublicKey(), false},
		{"a link to the holder of the key", link, held.PublicKey(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := dial(t.Context(), tc.sock, os.Geteuid(), tc.pub)
			if tc.ok {
				if err != nil || !bytes.Equal(s.PublicKey().Marshal(), tc.pub.Marshal()) {
					t.Fatalf("dial = %v, %v, want the signer of the key", s, err)
				}
				return
			}
			if !errors.Is(err, ErrNotTheHolder) {
				t.Fatalf("dial = %v, want %v", err, ErrNotTheHolder)
			}
		})
	}
}

func TestReadAgentExitsWhenItsSocketGoes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		moved func(t *testing.T, sock string)
	}{
		{"the socket is removed", func(t *testing.T, sock string) {
			if err := os.Remove(sock); err != nil {
				t.Fatal(err)
			}
		}},
		{"another file takes the socket's name", func(t *testing.T, sock string) {
			if err := os.Remove(sock); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newKey(t)
			sock, result := serveIn(t, s, os.Geteuid(), 10*time.Millisecond)
			if _, err := connect(t, sock).List(); err != nil {
				t.Fatal(err)
			}
			tc.moved(t, sock)
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("serve returned %v, want a clean stop", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the holder still serves a socket that is gone")
			}
		})
	}
}

func TestReadAgentRefusesASocketDirectoryOthersCanReach(t *testing.T) {
	const exe = "/nonexistent/tilism"
	open := func(t *testing.T) string {
		state := shortDir(t)
		run := filepath.Join(state, "run")
		if err := os.Mkdir(run, 0o755); err != nil { //nolint:gosec // G301: the directory that the guard must refuse
			t.Fatal(err)
		}
		if err := os.Chmod(run, 0o755); err != nil { //nolint:gosec // G302: the umask may have narrowed it
			t.Fatal(err)
		}
		return state
	}
	link := func(t *testing.T) string {
		state := shortDir(t)
		if err := os.Symlink(shortDir(t), filepath.Join(state, "run")); err != nil {
			t.Fatal(err)
		}
		return state
	}
	held, _ := newKey(t)
	pub := held.PublicKey()
	for _, tc := range []struct {
		name  string
		state func(*testing.T) string
		start bool
	}{
		{"Start, directory at 0755", open, true},
		{"Dial, directory at 0755", open, false},
		{"Start, the directory is a link to a private one", link, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tc.state(t)
			noEnv := func(string) string { return "" }
			sock, err := SocketPath(noEnv, state, pub)
			if err != nil {
				t.Fatal(err)
			}
			if tc.start {
				err = Start(t.Context(), exe, noEnv, state, pub, nil)
			} else {
				_, err = Dial(t.Context(), noEnv, state, pub)
			}
			if !errors.Is(err, ErrSocketDir) {
				t.Fatalf("got %v, want %v", err, ErrSocketDir)
			}
			if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the socket was made: %v", err)
			}
		})
	}
}

func TestANilKeyIsRefusedBeforeAnythingRuns(t *testing.T) {
	const exe = "/nonexistent/tilism"
	noEnv := func(string) string { return "" }
	for _, tc := range []struct {
		name string
		call func(state string) error
	}{
		{"Start", func(state string) error { return Start(t.Context(), exe, noEnv, state, nil, nil) }},
		{"Dial", func(state string) error {
			_, err := Dial(t.Context(), noEnv, state, nil)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := shortDir(t)
			if err := tc.call(state); err == nil {
				t.Fatal("a nil key was accepted")
			}
			if _, err := os.Lstat(filepath.Join(state, "run")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the socket directory was made: %v", err)
			}
		})
	}
}

func TestSocketPathUsesTheSessionDirectoryAndFitsASocket(t *testing.T) {
	first, _ := newKey(t)
	second, _ := newKey(t)
	pub, other := first.PublicKey(), second.PublicKey()
	long := "/" + strings.Repeat("a", 100)
	for _, tc := range []struct {
		name     string
		xdg      string
		owner    string
		wantDir  string
		wantFail string
	}{
		{"an absolute XDG_RUNTIME_DIR", "/run/user/1000", "/home/a/owner", "/run/user/1000/tilism", ""},
		{"no XDG_RUNTIME_DIR", "", "/home/a/owner", "/home/a/owner/run", ""},
		{"a relative XDG_RUNTIME_DIR", "run", "/home/a/owner", "/home/a/owner/run", ""},
		{"no absolute directory at all", "", "owner", "", "absolute"},
		{"a path over the socket limit", "", long, "", "--state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SocketPath(func(string) string { return tc.xdg }, tc.owner, pub)
			if tc.wantFail != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantFail) {
					t.Fatalf("SocketPath = %q, %v, want an error naming %q", got, err, tc.wantFail)
				}
				return
			}
			if err != nil || filepath.Dir(got) != tc.wantDir {
				t.Fatalf("SocketPath = %q, %v, want a socket in %s", got, err, tc.wantDir)
			}
			again, _ := SocketPath(func(string) string { return tc.xdg }, tc.owner, pub)
			elsewhere, _ := SocketPath(func(string) string { return tc.xdg }, tc.owner, other)
			if again != got || elsewhere == got {
				t.Errorf("the name must follow the key: %q, %q, %q", got, again, elsewhere)
			}
		})
	}
}

func TestEndsAtLogout(t *testing.T) {
	for _, tc := range []struct {
		name, goos, xdg string
		want            bool
	}{
		{"a Mac with no XDG_RUNTIME_DIR", "darwin", "", true},
		{"a Mac with an absolute XDG_RUNTIME_DIR", "darwin", "/run/user/501", true},
		{"a Linux with an absolute XDG_RUNTIME_DIR", "linux", "/run/user/1000", true},
		{"a Linux with no XDG_RUNTIME_DIR", "linux", "", false},
		{"a Linux with a relative XDG_RUNTIME_DIR", "linux", "run", false},
		{"a FreeBSD with no XDG_RUNTIME_DIR", "freebsd", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EndsAtLogout(func(string) string { return tc.xdg }, tc.goos); got != tc.want {
				t.Errorf("EndsAtLogout(%q, %q) = %v, want %v", tc.xdg, tc.goos, got, tc.want)
			}
		})
	}
}

func TestListenerOfRefusesWhatIsNotAListeningUnixSocket(t *testing.T) {
	dir := shortDir(t)
	listening, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "l"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listening.Close() })
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "l"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	served, err := listening.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = served.Close() })
	tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	dgram, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "d"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dgram.Close() })
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	unbound := os.NewFile(uintptr(fd), "unbound")
	t.Cleanup(func() { _ = unbound.Close() })
	own := func(f *os.File, err error) *os.File {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	for _, tc := range []struct {
		name       string
		f          *os.File
		acceptConn error
		ok         bool
	}{
		{"a listening unix socket", own(listening.File()), nil, true},
		{"a connected unix socket", own(conn.File()), nil, false},
		{"a listening tcp socket", own(tcp.File()), nil, false},
		{"a plain file", own(os.Open(os.DevNull)), nil, false},
		{"a unix stream socket when the kernel refuses SO_ACCEPTCONN", own(listening.File()), unix.ENOPROTOOPT, true},
		{"a unix datagram socket when the kernel refuses SO_ACCEPTCONN", own(dgram.File()), unix.ENOPROTOOPT, false},
		{"a tcp socket when the kernel refuses SO_ACCEPTCONN", own(tcp.File()), unix.ENOPROTOOPT, false},
		{"a connected unix socket when the kernel refuses SO_ACCEPTCONN", own(served.File()), unix.ENOPROTOOPT, false},
		{"an unbound unix socket when the kernel refuses SO_ACCEPTCONN", unbound, unix.ENOPROTOOPT, false},
		{"a listening unix socket when SO_ACCEPTCONN fails another way", own(listening.File()), unix.EPERM, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.acceptConn != nil {
				real := getsockoptInt
				getsockoptInt = func(fd, level, opt int) (int, error) {
					if opt == unix.SO_ACCEPTCONN {
						return 0, tc.acceptConn
					}
					return real(fd, level, opt)
				}
				t.Cleanup(func() { getsockoptInt = real })
			}
			l, err := listenerOf(tc.f)
			if err == nil {
				_ = l.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("listenerOf = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
