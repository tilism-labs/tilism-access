package keystest

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

// ServeKeyring starts a process-less ssh agent at sock that holds n new keys, so a test can present a holder of more
// than 1 key. It ends with the test.
func ServeKeyring(t testing.TB, sock string, n int) {
	t.Helper()
	ring := agent.NewKeyring()
	for range n {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
			t.Fatal(err)
		}
	}
	serve(t, sock, func(c net.Conn) { _ = agent.ServeAgent(ring, c) })
}

// ServeKey starts a process-less ssh agent at sock that holds key alone and signs with it. It ends with the test.
func ServeKey(t testing.TB, sock string, key ed25519.PrivateKey) {
	t.Helper()
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	serve(t, sock, func(c net.Conn) { _ = agent.ServeAgent(ring, c) })
}

// ServeSilentHolder starts a listener at sock that accepts every connection and never answers on it, as a holder that hangs
// does. It ends with the test.
func ServeSilentHolder(t testing.TB, sock string) {
	t.Helper()
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	serve(t, sock, func(c net.Conn) {
		mu.Lock()
		defer mu.Unlock()
		conns = append(conns, c)
	})
}

func serve(t testing.TB, sock string, handle func(net.Conn)) {
	t.Helper()
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		serving.Wait()
	})
	serving.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			serving.Go(func() { handle(c) })
		}
	})
}
