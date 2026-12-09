// Package keystest places a device's sealed read key for the tests of the packages that open it.
package keystest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
)

// ServeLoginHolder is [keys.Admin.StartLoginAgent] for a test: it runs [keys.ServeLoginKey] at the socket in a goroutine that
// ends with the test, so that no test starts a process that outlives it. When started is not nil, it counts the holders that it
// has started.
func ServeLoginHolder(t testing.TB, started *int) func(context.Context, string, ssh.PublicKey, []byte) error {
	t.Helper()
	var serving sync.WaitGroup
	t.Cleanup(serving.Wait) // t.Context() has ended by then
	return func(_ context.Context, sock string, _ ssh.PublicKey, key []byte) error {
		if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if errors.Is(err, syscall.EADDRINUSE) {
			return readagent.ErrAlreadyRunning
		}
		if err != nil {
			return err
		}
		in, out, err := os.Pipe()
		if err != nil {
			return err
		}
		if _, err := out.Write(key); err != nil {
			return err
		}
		_ = out.Close()
		if started != nil {
			*started++
		}
		serving.Go(func() {
			defer func() { _ = in.Close() }()
			if err := keys.ServeLoginKey(t.Context(), in, l, sock); err != nil {
				t.Errorf("ServeLoginKey: %v", err)
			}
		})
		return nil
	}
}

func NewReadKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// PlaceReadKey seals key into the sealed read key file of the owner state directory dir, under a fake store, and sets
// a.Stores to that store. It returns the store's name, which the test's state.json records as its read_key_store.
func PlaceReadKey(t testing.TB, a *keys.Admin, dir string, key *ecdsa.PrivateKey) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	store := secretstoretest.New(t, "fake-store")
	sealed, err := store.Seal(t.Context(), pem.EncodeToMemory(block))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.WriteNewKeyFile(filepath.Join(dir, keys.SealedReadKeyFile), sealed); err != nil {
		t.Fatal(err)
	}
	a.Stores = store
	return store.Name()
}
