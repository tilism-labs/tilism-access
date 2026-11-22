package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func testCert(t *testing.T) []byte {
	t.Helper()
	cert := &ssh.Certificate{Key: signerN(agentM).PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "agent-m", ValidPrincipals: []string{"deploy@s1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signerN(caKey)); err != nil {
		t.Fatal(err)
	}
	return cert.Marshal()
}

func bigCert(t *testing.T) []byte {
	t.Helper()
	cert := &ssh.Certificate{
		Key: signerN(agentM).PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "agent-m", ValidPrincipals: []string{"deploy@s1"}, ValidBefore: ssh.CertTimeInfinity,
		Permissions: ssh.Permissions{Extensions: map[string]string{"big": strings.Repeat("a", ownerv1.MaxCert)}},
	}
	if err := cert.SignCert(rand.Reader, signerN(caKey)); err != nil {
		t.Fatal(err)
	}
	return cert.Marshal()
}

func spendAt(t *testing.T, ts, issued time.Time) Spend {
	t.Helper()
	return Spend{ID: askID, Digest: sha256.Sum256([]byte("ask")), TS: uint64(ts.Unix()), Issued: issued.Unix(), Cert: testCert(t)} //nolint:gosec // a fixed positive time
}

func TestPruneDropsASpendOnlyWhenItsTSAndIssueTimeArePastTheRetention(t *testing.T) {
	for _, row := range []struct {
		name       string
		ts, issued time.Time
		at         time.Duration
		kept       bool
	}{
		{"a spend 720 seconds old", epoch, epoch, 720 * time.Second, true},
		{"a spend 721 seconds old", epoch, epoch, 721 * time.Second, false},
		{"an old ts whose issue time is inside the retention", epoch.Add(-300 * time.Second), epoch, 720 * time.Second, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "spends")
			s, err := OpenSpends(t.Context(), dir, epoch, quiet)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Spend(t.Context(), spendAt(t, row.ts, row.issued)); err != nil {
				t.Fatal(err)
			}
			at := epoch.Add(row.at)
			if err := s.Prune(t.Context(), at); err != nil {
				t.Fatal(err)
			}
			again, err := OpenSpends(t.Context(), dir, at, quiet)
			if err != nil {
				t.Fatal(err)
			}
			_, kept := s.Spent(askID)
			_, keptOnDisk := again.Spent(askID)
			if kept != row.kept || keptOnDisk != row.kept {
				t.Errorf("kept %v, and %v after a reopen; want %v", kept, keptOnDisk, row.kept)
			}
		})
	}
}

func TestOpenSpendsKeepsAnEntryItCannotReadOutOfTheStoreAndTheStoreOpen(t *testing.T) {
	const (
		removed = iota
		skipped
		unknown
	)
	good := spendFile{ID: askID, Digest: make([]byte, sha256.Size), TS: 1, Issued: 1, Cert: testCert(t)}
	encode := func(edit func(f *spendFile)) []byte {
		f := good
		edit(&f)
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, row := range []struct {
		name, file string
		raw        []byte
		want       int
	}{
		{"a temporary file that a crash left", "." + askID + ".tmp-1", []byte("{"), removed},
		{"a stray file", "notes", encode(func(*spendFile) {}), skipped},
		{"a subdirectory that is no ID", "lost+found", nil, skipped},
		{"the spend of another ID", "ffffffffffffffffffffffffffffffff", encode(func(*spendFile) {}), unknown},
		{"a file that is not JSON", askID, []byte("{"), unknown},
		{"a digest that is not SHA-256's size", askID, encode(func(f *spendFile) { f.Digest = f.Digest[1:] }), unknown},
		{"an issue time before 1970", askID, encode(func(f *spendFile) { f.Issued = -1 }), unknown},
		{"a ts that is no safe integer", askID, encode(func(f *spendFile) { f.TS = canon.MaxSafeInt + 1 }), unknown},
		{"a certificate over the cap", askID, encode(func(f *spendFile) { f.Cert = bigCert(t) }), unknown},
		{"a certificate that does not parse", askID, encode(func(f *spendFile) { f.Cert = []byte("cert") }), unknown},
		{"a subdirectory that is an ID", askID, nil, unknown},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, row.file)
			var err error
			if row.raw == nil {
				err = os.Mkdir(path, 0o700)
			} else {
				err = os.WriteFile(path, row.raw, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			var logged strings.Builder
			s, err := OpenSpends(t.Context(), dir, epoch, slog.New(slog.NewTextHandler(&logged, nil)))
			if err != nil {
				t.Fatalf("OpenSpends = %v; want a store", err)
			}
			sp, spent := s.Spent(row.file)
			if spent != (row.want == unknown) || spent && (sp.Digest != [sha256.Size]byte{} || sp.ID != row.file) {
				t.Errorf("Spent = %+v, %v; want %v with no digest", sp, spent, row.want == unknown)
			}
			if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) != (row.want == removed) {
				t.Errorf("the entry's file: %v; want it removed only for a temporary file", statErr)
			}
			if row.want != removed && !strings.Contains(logged.String(), row.file) {
				t.Errorf("the log %q does not name %s", logged.String(), row.file)
			}
		})
	}
}

func TestOpenSpendsFailsWhenTheDirectoryIsNoDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spends")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSpends(t.Context(), path, epoch, quiet); !errors.Is(err, ErrSpends) {
		t.Fatalf("OpenSpends = %v; want %v", err, ErrSpends)
	}
}

func TestSpendRefusesAnIDThatIsSpentAlready(t *testing.T) {
	s := openSpends(t)
	first := spendAt(t, epoch, epoch)
	if err := s.Spend(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := s.Spend(t.Context(), spendAt(t, epoch, epoch)); !errors.Is(err, ErrSpends) {
		t.Fatalf("the second Spend = %v; want %v", err, ErrSpends)
	}
	if got, _ := s.Spent(askID); string(got.Cert) != string(first.Cert) {
		t.Errorf("the second Spend replaced the first")
	}
}
