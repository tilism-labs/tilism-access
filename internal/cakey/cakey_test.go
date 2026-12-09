package cakey

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
)

const helperEnv = "TILISM_CAKEY_TEST_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

var me = os.Geteuid()

func path(t *testing.T) string { return filepath.Join(t.TempDir(), "key") }

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func ecdsaKeyFile(t *testing.T, p string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadFileLoadsTheKeyCreateFileMade(t *testing.T) {
	p := path(t)
	made, err := CreateFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode() != 0o600 {
		t.Fatalf("the key file is %v, %v; want mode 0600", fi, err)
	}
	loaded, err := LoadFile(p, me, names.FileCAKey)
	if err != nil {
		t.Fatal(err)
	}
	if !sameKey(made.PublicKey(), loaded.PublicKey()) {
		t.Fatal("the loaded key is not the one that was made")
	}
}

func TestLoadFileRefusesAFileTheCAMayNotUse(t *testing.T) {
	good := path(t)
	if _, err := CreateFile(good); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name  string
		setup func(t *testing.T, p string)
		uid   int
	}{
		{"a link to a good key", func(t *testing.T, p string) {
			if err := os.Symlink(good, p); err != nil {
				t.Fatal(err)
			}
		}, me},
		{"a directory", func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}, me},
		{"a FIFO", func(t *testing.T, p string) {
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
		}, me},
		{"a file the group can read", func(t *testing.T, p string) { copyKey(t, good, p, 0o640) }, me},
		{"a file the others can read", func(t *testing.T, p string) { copyKey(t, good, p, 0o604) }, me},
		{"a file of another owner", func(t *testing.T, p string) { copyKey(t, good, p, 0o600) }, me + 1},
		{"a good file in a directory the group can write", func(t *testing.T, p string) {
			copyKey(t, good, p, 0o600)
			chmod(t, filepath.Dir(p), 0o770)
		}, me},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			p := path(t)
			r.setup(t, p)
			if _, err := LoadFile(p, r.uid, names.FileCAKey); !errors.Is(err, ErrKeyFile) {
				t.Fatalf("LoadFile = %v, want ErrKeyFile", err)
			}
		})
	}
}

func copyKey(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	raw, err := os.ReadFile(from) //nolint:gosec // G304: a file in the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, raw, 0o600); err != nil { //nolint:gosec // G703: a path in the test's own directory
		t.Fatal(err)
	}
	chmod(t, to, mode)
}

func TestLoadFileOfAMissingFileIsNotExist(t *testing.T) {
	_, err := LoadFile(path(t), me, names.FileCAKey)
	if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrKeyFile) {
		t.Fatalf("LoadFile = %v, want not-exist and not ErrKeyFile", err)
	}
}

func TestLoadFileRefusesAKeyThatIsNotEd25519(t *testing.T) {
	p := path(t)
	ecdsaKeyFile(t, p)
	if _, err := LoadFile(p, me, names.FileCAKey); !errors.Is(err, ErrKeyType) {
		t.Fatalf("LoadFile = %v, want ErrKeyType", err)
	}
}

func TestLoadTPMLoadsTheKeyCreateTPMMade(t *testing.T) {
	chip, p := tpmtest.New(), path(t)
	made, err := CreateTPM(t.Context(), chip, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = made.Close() })
	if fi, err := os.Stat(p); err != nil || fi.Mode() != 0o600 {
		t.Fatalf("the blob file is %v, %v; want mode 0600", fi, err)
	}
	loaded, err := LoadTPM(t.Context(), chip, p, me)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = loaded.Close() })
	if !sameKey(made.PublicKey(), loaded.PublicKey()) {
		t.Fatal("the loaded key is not the one that was made")
	}
}

func TestLoadAndCreateRemoveTheLeftoverTemporaryLink(t *testing.T) {
	rows := map[string]func(p string) error{
		"load": func(p string) error {
			if _, err := CreateFile(p); err != nil {
				return err
			}
			if err := os.Link(p, leftover(p)); err != nil {
				return err
			}
			_, err := LoadFile(p, me, names.FileCAKey)
			return err
		},
		"create": func(p string) error {
			if err := os.WriteFile(leftover(p), []byte("half a key"), 0o600); err != nil {
				return err
			}
			_, err := CreateFile(p)
			return err
		},
	}
	for name, run := range rows {
		t.Run(name, func(t *testing.T) {
			p := path(t)
			if err := run(p); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(leftover(p)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the leftover temporary link is still there: %v", err)
			}
		})
	}
}

func leftover(p string) string {
	return filepath.Join(filepath.Dir(p), keys.TempKeyName(filepath.Base(p)))
}

func TestCreateNeverReplacesAnExistingKeyFile(t *testing.T) {
	creators := map[string]func(p string) error{
		"file": func(p string) error { _, err := CreateFile(p); return err },
		"tpm": func(p string) error {
			k, err := CreateTPM(t.Context(), tpmtest.New(), p)
			if err == nil {
				_ = k.Close()
			}
			return err
		},
	}
	for name, create := range creators {
		t.Run(name, func(t *testing.T) {
			p := path(t)
			if err := os.WriteFile(p, []byte("the key in use"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := create(p); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("create over an existing file = %v, want ErrExist", err)
			}
			if got, err := os.ReadFile(p); err != nil || string(got) != "the key in use" { //nolint:gosec // G304: a file in the test's own directory
				t.Fatalf("the existing file now holds %q, %v", got, err)
			}
		})
	}
}

// An exec key with no pinned public key is refused before any helper runs, because the first key a helper answers would
// become the CA's.
func TestLoadExecRefusesAnUnpinnedKey(t *testing.T) {
	_, err := LoadExec(t.Context(), []string{"/nonexistent/helper"}, "")
	if !errors.Is(err, ErrUnpinned) {
		t.Fatalf("LoadExec = %v, want ErrUnpinned", err)
	}
}

func TestLoadExecSignsACertificateUnderThePinnedKey(t *testing.T) {
	t.Setenv(helperEnv, "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	s, err := LoadExec(ctx, []string{os.Args[0], "--"}, signertest.Pub())
	if err != nil {
		t.Fatal(err)
	}
	if !sameKey(s.PublicKey(), signertest.PublicKey()) {
		t.Fatal("the signer is not the pinned key")
	}
	cert := &ssh.Certificate{Key: s.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"ops@host.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, s); err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(auth ssh.PublicKey) bool { return sameKey(auth, signertest.PublicKey()) }}
	if err := checker.CheckCert("ops@host.example", cert); err != nil {
		t.Fatalf("the certificate does not verify under the pinned key: %v", err)
	}
}
