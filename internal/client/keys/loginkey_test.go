package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

const (
	tierSecretService = "secret-service"
	tierSystemdCreds  = "systemd-creds"
)

// loginRig uses a short owner state directory because a unix socket's path is limited and t.TempDir() names its directory
// after the test.
type loginRig struct {
	admin   Admin
	dir     string
	sock    string
	store   *secretstoretest.Fake
	state   State
	start   func(context.Context, string, ssh.PublicKey, []byte) error
	started int

	sealedPub  ssh.PublicKey
	heldPub    ssh.PublicKey
	foreignPub ssh.PublicKey
}

func newLoginRig(t *testing.T, tier string) *loginRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "k") //nolint:usetesting // t.TempDir() names the directory after the test, which can pass the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &loginRig{dir: dir, store: secretstoretest.New(t, tier)}
	if r.sock, err = readagent.LoginSocketPath(dir); err != nil {
		t.Fatal(err)
	}
	_, pub := newLoginKeyPair(t)
	r.state = State{ReadKey: keyLine(pub), ReadKeyStore: tier}
	r.admin = New(func(string) string { return "" })
	r.admin.Stores = r.store
	r.start = r.serveHolder(t)
	r.admin.StartLoginAgent = r.start
	return r
}

func (r *loginRig) serveHolder(t *testing.T) func(context.Context, string, ssh.PublicKey, []byte) error {
	t.Helper()
	var serving sync.WaitGroup
	t.Cleanup(serving.Wait)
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
		r.started++
		serving.Go(func() {
			defer func() { _ = in.Close() }()
			if err := ServeLoginKey(t.Context(), in, l, sock); err != nil {
				t.Errorf("ServeLoginKey: %v", err)
			}
		})
		return nil
	}
}

func (r *loginRig) path(name string) string { return filepath.Join(r.dir, name) }

func (r *loginRig) call(t *testing.T, start bool) (ssh.PublicKey, error) {
	t.Helper()
	return r.admin.LoginKey(t.Context(), r.dir, r.state, start)
}

func (r *loginRig) recordReadHelper(t *testing.T) {
	t.Helper()
	pub := signertest.OtherPublicKey()
	pin, err := signer.Pin(pub)
	if err != nil {
		t.Fatal(err)
	}
	r.state = State{}
	r.state.SetReadHelper(ReadHelper{pub: pub, config: signer.Config{Kind: signer.KindExec, Cmd: []string{"/usr/bin/h", "--key", "read"}, Pub: pin}})
	if err := r.state.validate(); err != nil {
		t.Fatal(err)
	}
}

func (r *loginRig) seal(t *testing.T) {
	t.Helper()
	priv, pub := newLoginKeyPair(t)
	writeFile(t, r.path(SealedLoginKeyFile), string(sealedKeyFile(t, r.store, priv)))
	r.sealedPub = pub
}

func (r *loginRig) startHolderOf(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, pub := newLoginKeyPair(t)
	if err := r.start(t.Context(), r.sock, pub, privateKeyFile(t, priv)); err != nil {
		t.Fatal(err)
	}
	return pub
}

func (r *loginRig) writePub(t *testing.T, pub ssh.PublicKey) {
	t.Helper()
	writeFile(t, r.path(LoginPubFile), keyLine(pub)+"\n")
}

func (r *loginRig) runHolder(t *testing.T) {
	t.Helper()
	pub, err := r.call(t, true)
	if err != nil {
		t.Fatal(err)
	}
	r.heldPub = pub
}

func (r *loginRig) files(t *testing.T) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(r.dir, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func (r *loginRig) noPlainPrivateKey(t *testing.T, skip ...string) {
	t.Helper()
	err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(r.dir, path)
		if slices.Contains(skip, rel) {
			return nil
		}
		f, err := os.Open(path) //nolint:gosec // G304: a file of the test's own temporary directory
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
			t.Errorf("%s holds a private key that no store sealed", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func equalKeys(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && bytes.Equal(a.Marshal(), b.Marshal())
}

func keyName(k ssh.PublicKey) string {
	if k == nil {
		return "no key"
	}
	return ssh.FingerprintSHA256(k)
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLoginKeyCoversEveryStoreAndHolder(t *testing.T) {
	keyring := []string{tierSecretService, tierSystemdCreds}
	tests := []struct {
		name           string
		tiers          []string
		setup          func(t *testing.T, r *loginRig)
		noStart        bool
		want           func(r *loginRig) ssh.PublicKey
		wantErr        string
		wantIs         error
		started, opens int
		kept           string
	}{
		{
			name: "no sealed file and no holder: the key is made, sealed, opened back and held", tiers: keyring,
			setup: func(*testing.T, *loginRig) {}, started: 1, opens: 1,
		},
		{
			name: "a sealed file and no holder: it is opened and held", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) { r.seal(t) }, started: 1, opens: 1,
			want: func(r *loginRig) ssh.PublicKey { return r.sealedPub },
		},
		{
			name: "a sealed file and the holder of the key that login/id.pub names: the store is not called", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				r.seal(t)
				r.runHolder(t)
			},
			want: func(r *loginRig) ssh.PublicKey { return r.heldPub },
		},
		{
			name: "a sealed file and the holder of another key: it is retired and the sealed key is held", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				r.seal(t)
				r.writePub(t, r.sealedPub)
				r.foreignPub = r.startHolderOf(t)
			},
			want: func(r *loginRig) ssh.PublicKey { return r.sealedPub }, started: 1, opens: 1,
		},
		{
			name: "a passphrase tier with no holder: a fresh key is held and nothing is sealed", tiers: []string{passphraseStoreName},
			setup: func(*testing.T, *loginRig) {}, started: 1,
		},
		{
			name: "a read key that a helper holds: a fresh key is held and no store is asked", tiers: []string{helperReadKeyStore},
			setup: func(t *testing.T, r *loginRig) { r.recordReadHelper(t) }, started: 1,
		},
		{
			name: "a passphrase tier with the holder of the key that login/id.pub names: nothing is made", tiers: []string{passphraseStoreName},
			setup: func(t *testing.T, r *loginRig) { r.runHolder(t) },
			want:  func(r *loginRig) ssh.PublicKey { return r.heldPub },
		},
		{
			name: "a plain OpenSSH key where the sealed file goes", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				priv, _ := newLoginKeyPair(t)
				writeFile(t, r.path(SealedLoginKeyFile), string(privateKeyFile(t, priv)))
			},
			wantErr: "is a plain key that no store sealed", kept: SealedLoginKeyFile,
		},
		{
			name: "a link where the sealed file goes", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				r.seal(t)
				if err := os.Rename(r.path(SealedLoginKeyFile), r.path("elsewhere")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(r.path("elsewhere"), r.path(SealedLoginKeyFile)); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "a link there is refused", kept: SealedLoginKeyFile,
		},
		{
			name: "a FIFO where the sealed file goes", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				if err := os.MkdirAll(filepath.Dir(r.path(SealedLoginKeyFile)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := syscall.Mkfifo(r.path(SealedLoginKeyFile), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "is not a regular file", kept: SealedLoginKeyFile,
		},
		{
			name: "a sealed file that others can read", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				r.seal(t)
				if err := os.Chmod(r.path(SealedLoginKeyFile), 0o644); err != nil { //nolint:gosec // G302: the mode that the refusal is about
					t.Fatal(err)
				}
			},
			wantErr: "has mode 0644", kept: SealedLoginKeyFile,
		},
		{
			name: "a sealed file of 17 KiB", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				writeFile(t, r.path(SealedLoginKeyFile), strings.Repeat("x", MaxKeyFile+1))
			},
			wantIs: localstate.ErrTooLarge, kept: SealedLoginKeyFile,
		},
		{
			name: "no holder and no start: nothing is opened, made or started", tiers: []string{tierSecretService, passphraseStoreName},
			setup: func(*testing.T, *loginRig) {}, noStart: true, wantIs: ErrLoginKeyNotHeld,
		},
		{
			name: "a holder of another key and no start: nothing is retired or started", tiers: keyring,
			setup: func(t *testing.T, r *loginRig) {
				r.seal(t)
				r.foreignPub = r.startHolderOf(t)
			},
			noStart: true, wantIs: ErrLoginKeyNotHeld,
		},
		{
			name: "a plain login/id from the earlier design: refused before the store is called", tiers: []string{tierSecretService, passphraseStoreName},
			setup: func(t *testing.T, r *loginRig) {
				priv, _ := newLoginKeyPair(t)
				writeFile(t, r.path("login/id"), string(privateKeyFile(t, priv)))
			},
			wantErr: "is a login key in a plain file", kept: "login/id",
		},
		{
			name: "the temporary file of that plain key: refused too", tiers: []string{tierSecretService},
			setup:   func(t *testing.T, r *loginRig) { writeFile(t, r.path("login/.id.new"), "half a key") },
			wantErr: "is a login key in a plain file", kept: "login/.id.new",
		},
		{
			name: "a state with a read key and no store that sealed it", tiers: []string{tierSecretService},
			setup: func(_ *testing.T, r *loginRig) { r.state.ReadKeyStore = "" }, wantErr: "records a read key and no store",
		},
		{
			name: "a state with no read key", tiers: []string{tierSecretService},
			setup: func(_ *testing.T, r *loginRig) { r.state = State{} }, wantErr: "has no read key",
		},
	}
	for _, tc := range tests {
		for _, tier := range tc.tiers {
			t.Run(tc.name+" ("+tier+")", func(t *testing.T) {
				r := newLoginRig(t, tier)
				tc.setup(t, r)
				r.started = 0
				var keptBefore []byte
				if fi, err := os.Lstat(r.path(tc.kept)); tc.kept != "" && err == nil && fi.Mode().IsRegular() {
					keptBefore = mustRead(t, r.path(tc.kept))
				}
				filesBefore, opensBefore := r.files(t), r.store.Opens()

				got, err := r.call(t, !tc.noStart)

				refused := tc.wantErr != "" || tc.wantIs != nil
				switch {
				case !refused && err != nil:
					t.Fatalf("LoginKey = %v, want a key", err)
				case refused && err == nil:
					t.Fatalf("LoginKey = %s, want a refusal", keyName(got))
				case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
					t.Fatalf("LoginKey = %v, want an error saying %q", err, tc.wantErr)
				case tc.wantIs != nil && !errors.Is(err, tc.wantIs):
					t.Fatalf("LoginKey = %v, want %v", err, tc.wantIs)
				}
				if r.started != tc.started {
					t.Errorf("LoginKey started %d holders, want %d", r.started, tc.started)
				}
				if opened := r.store.Opens() - opensBefore; opened != tc.opens {
					t.Errorf("LoginKey opened %d files through the store, want %d", opened, tc.opens)
				}
				if refused {
					if filesAfter := r.files(t); !slices.Equal(filesBefore, filesAfter) {
						t.Errorf("a refusal changed the owner state directory: %v, was %v", filesAfter, filesBefore)
					}
				} else {
					r.checkHeld(t, tier, got, tc.want)
				}
				if keptBefore != nil && !bytes.Equal(mustRead(t, r.path(tc.kept)), keptBefore) {
					t.Errorf("the file %s was changed", tc.kept)
				}
				if tc.kept == "" {
					r.noPlainPrivateKey(t)
				} else {
					r.noPlainPrivateKey(t, tc.kept)
				}
			})
		}
	}
}

func (r *loginRig) checkHeld(t *testing.T, tier string, got ssh.PublicKey, want func(*loginRig) ssh.PublicKey) {
	t.Helper()
	held, err := readagent.Holds(t.Context(), r.sock)
	if err != nil || !equalKeys(held, got) {
		t.Errorf("the holder at the login socket holds %s (%v), not the key that LoginKey returned", keyName(held), err)
	}
	if file := mustRead(t, r.path(LoginPubFile)); string(file) != keyLine(got)+"\n" {
		t.Errorf("login/id.pub is %q, want the key that LoginKey returned", file)
	}
	switch {
	case want != nil && !equalKeys(got, want(r)):
		t.Errorf("LoginKey returned %s, want %s", keyName(got), keyName(want(r)))
	case want == nil && equalKeys(got, r.foreignPub):
		t.Error("LoginKey returned the key of a holder that nothing certified")
	}
	_, sealedErr := os.Lstat(r.path(SealedLoginKeyFile))
	if (sealedErr == nil) != (tier != passphraseStoreName && tier != helperReadKeyStore) {
		t.Errorf("login/id.sealed exists = %v on the %s tier", sealedErr == nil, tier)
	}
}

func TestOnlyAnEd25519KeyThatLoginPubNamesIsTheLoginKey(t *testing.T) {
	_, ed := newLoginKeyPair(t)
	_, other := newLoginKeyPair(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ssh.NewPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		file *string
		held ssh.PublicKey
		want bool
	}{
		{"a file that names the key", ptr(keyLine(ed) + "\n"), ed, true},
		{"a file that names another key", ptr(keyLine(other) + "\n"), ed, false},
		{"an ecdsa key that the file names", ptr(keyLine(ec) + "\n"), ec, false},
		{"a file that is no key line", ptr("not a key\n"), ed, false},
		{"no file", nil, ed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "id.pub")
			if tc.file != nil {
				writeFile(t, path, *tc.file)
			}
			if got := isLoginPub(tc.held, path); got != tc.want {
				t.Errorf("isLoginPub = %v, want %v", got, tc.want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestLoginKeyToHoldTakesTheSealedFileOnlyOfItsOwnUser(t *testing.T) {
	for _, tc := range []struct {
		name     string
		euid     int
		wantErr  string
		wantOpen int
	}{
		{"the file of the user that runs", os.Geteuid(), "", 1},
		{"the file of another user", os.Geteuid() + 1, "is owned by uid", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newLoginRig(t, tierSecretService)
			r.seal(t)
			key, pub, err := r.admin.loginKeyToHold(t.Context(), r.dir, tc.euid, r.store)
			defer clear(key)
			if tc.wantErr == "" && (err != nil || !equalKeys(pub, r.sealedPub)) {
				t.Errorf("loginKeyToHold = %s, %v, want the sealed key", keyName(pub), err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("loginKeyToHold = %v, want an error saying %q", err, tc.wantErr)
			}
			if got := r.store.Opens(); got != tc.wantOpen {
				t.Errorf("the store opened %d files, want %d", got, tc.wantOpen)
			}
		})
	}
}

func TestLoginKeyRepairsAFailureBetweenItsDurableSteps(t *testing.T) {
	for _, tier := range []string{tierSecretService, passphraseStoreName} {
		t.Run(tier, func(t *testing.T) {
			r := newLoginRig(t, tier)
			writeFile(t, r.path(LoginPubFile+"/in-the-way"), "x")
			if _, err := r.call(t, true); err == nil {
				t.Fatal("LoginKey returned a key although login/id.pub could not be written")
			}
			first, err := readagent.Holds(t.Context(), r.sock)
			if err != nil {
				t.Fatalf("the holder that started before the failure does not answer: %v", err)
			}
			if err := os.RemoveAll(r.path(LoginPubFile)); err != nil {
				t.Fatal(err)
			}
			second, err := r.call(t, true)
			if err != nil {
				t.Fatalf("the next run did not repair it: %v", err)
			}
			if same := equalKeys(first, second); same != (tier != passphraseStoreName) {
				t.Errorf("the next run held the first key again = %v on the %s tier", same, tier)
			}
			r.checkHeld(t, tier, second, nil)
		})
	}
}

func TestLoginKeyJoinsAHolderThatAnotherRunStartedOnlyForItsKey(t *testing.T) {
	for _, tc := range []struct {
		name    string
		holder  func(t *testing.T, r *loginRig)
		wantErr bool
	}{
		{"it holds the sealed key", func(t *testing.T, r *loginRig) {
			f, err := openSealedFile(r.path(SealedLoginKeyFile))
			if err != nil {
				t.Fatal(err)
			}
			key, s, err := unsealedKey(t.Context(), f, r.path(SealedLoginKeyFile), loginKeyKind(), os.Geteuid(), r.store)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.start(t.Context(), r.sock, s.PublicKey(), key); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"it holds another key", func(t *testing.T, r *loginRig) { r.foreignPub = r.startHolderOf(t) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newLoginRig(t, tierSecretService)
			r.seal(t)
			r.admin.StartLoginAgent = func(ctx context.Context, sock string, pub ssh.PublicKey, key []byte) error {
				tc.holder(t, r)
				return r.start(ctx, sock, pub, key)
			}
			got, err := r.call(t, true)
			if (err != nil) != tc.wantErr {
				t.Fatalf("LoginKey = %s, %v, want an error = %v", keyName(got), err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, readagent.ErrNotTheHolder) {
				t.Errorf("LoginKey = %v, want %v", err, readagent.ErrNotTheHolder)
			}
		})
	}
}
