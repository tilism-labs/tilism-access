package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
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

func TestRetireKeepingReadsNothingByThePathOfADirectoryThatItReadsThroughItsRoot(t *testing.T) {
	t.Parallel()
	parent, err := os.MkdirTemp("", "r") //nolint:usetesting // t.TempDir() names the directory after the test, which can pass the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	store := secretstoretest.New(t, "fake-store")
	a := New(func(string) string { return "" })
	a.Stores = store
	dir, elsewhere := filepath.Join(parent, "d"), filepath.Join(parent, "e")
	for _, d := range []string{dir, filepath.Join(elsewhere, loginDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := localstate.OpenPrivateRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.Rename(dir, dir+".opened"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, dir); err != nil {
		t.Fatal(err)
	}
	_, read := newReadKeyPair(t)
	_, login := newReadKeyPair(t)
	if err := os.WriteFile(filepath.Join(elsewhere, LoginPubFile), []byte(keyLine(login)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := listenAt(t, a, dir, read)
	s := State{ReadKey: keyLine(read), ReadKeyStore: store.Name()}
	if err := a.RetireKeeping(t.Context(), root, dir, s, filepath.Join(parent, "owner"), State{}); err != nil {
		t.Fatal(err)
	}
	if got, want := store.Forgotten(), []string{ssh.FingerprintSHA256(read)}; !slices.Equal(got, want) {
		t.Errorf("the store forgot %v, want %v, the keys of the directory that was opened alone", got, want)
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Errorf("the socket in the run directory that the path names: %v, want it kept", err)
	}
}

func TestCheckRetiredRemovableKeepsADirectoryThatHoldsAKeyOfTheHeadOrNoStateThatSaysWhose(t *testing.T) {
	t.Parallel()
	acct := Account{Tenant: "123e4567-e89b-42d3-a456-426614174000", URL: "https://coordinator.example.com:8443", Pin: "sha256:" + strings.Repeat("a", 64)}
	heldPriv, held := newReadKeyPair(t)
	freePriv, free := newReadKeyPair(t)
	head := policydoc.Doc{AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: keyLine(held), Label: "backup-1", Kind: policydoc.KindRecovery}), AdminThreshold: 1}
	private := func(k ed25519.PrivateKey) string {
		block, err := ssh.MarshalPrivateKey(k, "")
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(block))
	}
	ours := State{Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin}
	other := ours
	other.Tenant = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
	deviceHeld := ours
	deviceHeld.ReadKey = keyLine(held)
	overCap := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Repeat("A", MaxKeyFile) + "\n-----END OPENSSH PRIVATE KEY-----\n"
	tests := []struct {
		name   string
		state  *State
		files  map[string]string
		linked bool
		keeps  string
	}{
		{name: "nothing but its lock files"},
		{name: "its state alone", state: &ours},
		{name: "key files of a key that the head does not hold", state: &ours, files: map[string]string{"keys/mac": private(freePriv), "keys/mac.pub": keyLine(free) + "\n"}},
		{name: "a link to a key file of the head, which is not followed", state: &ours, linked: true},
		{name: "a private key file of the head below a subdirectory", state: &ours, files: map[string]string{"keys/old/backup-1": private(heldPriv)}, keeps: "keys/old/backup-1"},
		{name: "a public file of a key of the head", state: &ours, files: map[string]string{"keys/backup-1.pub": keyLine(held) + "\n"}, keeps: "keys/backup-1.pub"},
		{name: "a private key file whose public key can't be read", state: &ours, files: map[string]string{"key": "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"}, keeps: "/key"}, //nolint:gosec // G101: an armour that holds no key, which the test needs unreadable
		{name: "a private key file over the cap of a key file", state: &ours, files: map[string]string{"keys/big": overCap}, keeps: "keys/big"},
		{name: "a state whose device's read key the head holds", state: &deviceHeld, keeps: "a key of the device whose state it holds"},
		{name: "files and no state", files: map[string]string{"head.json": "{}"}, keeps: "no state.json"},
		{name: "a state that this Tilism Access can't read", files: map[string]string{localstate.StateFile: "{"}, keeps: "can't be read"},
		{name: "a state of another account", state: &other, keeps: "another account"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			dir := filepath.Join(parent, "owner-retired-20261123T110800Z")
			files := map[string]string{localstate.OwnerLockFile: "", localstate.EnsureLockFile: ""}
			maps.Copy(files, tc.files)
			for name, content := range files {
				if err := localstate.WriteFile(filepath.Join(dir, name), []byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.state != nil {
				if err := Save(dir, *tc.state); err != nil {
					t.Fatal(err)
				}
			}
			if tc.linked {
				outside := filepath.Join(parent, "backup-1")
				if err := os.WriteFile(outside, []byte(private(heldPriv)), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(dir, "keys", "out")); err != nil {
					t.Fatal(err)
				}
			}
			root, err := localstate.OpenPrivateRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			_, err = CheckRetiredRemovable(root, dir, acct, head)
			if (tc.keeps == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.keeps)) {
				t.Errorf("CheckRetiredRemovable = %v, want %q", err, tc.keeps)
			}
		})
	}
}
