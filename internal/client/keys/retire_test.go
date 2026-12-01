package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

func TestRetireDeviceEndsWhatTheRetiredStateKeptOutsideItsDirectory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		keepRead bool
	}{
		{name: "a device in its place that keeps none of its keys"},
		{name: "a device in its place that keeps its read key", keepRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run, err := os.MkdirTemp("", "r") //nolint:usetesting // t.TempDir() names the directory after the test, which can pass the socket path limit
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(run) })
			store := secretstoretest.New(t, "fake-store")
			a := New(func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return run
				}
				return ""
			})
			a.Stores = store
			dir := t.TempDir()
			_, admin := newReadKeyPair(t)
			_, read := newReadKeyPair(t)
			_, login := newReadKeyPair(t)
			sealPriv, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			_, seal, err := sealKeyPEM(sealPriv)
			if err != nil {
				t.Fatal(err)
			}
			s := State{
				Keys:    []Key{{Label: "mac", Pub: keyLine(admin), Kind: signer.KindFile, Signer: signer.Config{Kind: signer.KindFile}}},
				ReadKey: keyLine(read), ReadKeyStore: store.Name(), SealKey: base64.StdEncoding.EncodeToString(sealPriv.PublicKey().Bytes()),
			}
			if err := os.MkdirAll(filepath.Join(dir, loginDir), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, LoginPubFile), []byte(keyLine(login)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			sock := listenAt(t, a, dir, read)
			var keep []ssh.PublicKey
			want := []string{ssh.FingerprintSHA256(read), ssh.FingerprintSHA256(seal), ssh.FingerprintSHA256(login)}
			if tc.keepRead {
				keep, want = []ssh.PublicKey{read}, want[1:]
			}
			if err := a.RetireDevice(t.Context(), dir, s, keep); err != nil {
				t.Fatal(err)
			}
			if got := store.Forgotten(); !slices.Equal(got, want) {
				t.Errorf("the store forgot %v, want %v", got, want)
			}
			if _, err := os.Lstat(sock); errors.Is(err, fs.ErrNotExist) == tc.keepRead {
				t.Errorf("the read key's holder socket after the retire: %v, want it there only while the read key is kept", err)
			}
		})
	}
}

func listenAt(t *testing.T, a Admin, dir string, pub ssh.PublicKey) string {
	t.Helper()
	sock, err := readagent.SocketPath(a.Getenv, dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = l.Close() })
	return sock
}
