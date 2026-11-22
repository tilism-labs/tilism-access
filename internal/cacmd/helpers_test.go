package cacmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const tenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"

var quiet = slog.New(slog.DiscardHandler)

type setup struct {
	root string
	cfg  Config
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	root := sshsigtest.ScratchDir(t)
	s := &setup{root: root, cfg: Config{
		CoordinatorURL: "https://127.0.0.1:1", CoordinatorPin: svc.LeafPin([]byte("a certificate")).String(), Tenant: tenant,
		KeyCustody: CustodyFile, CAKeyFile: filepath.Join(root, "ca.key"), RelayKeyFile: filepath.Join(root, "relay.key"),
		StateDir: filepath.Join(root, "state"),
	}}
	for _, p := range []string{s.cfg.CAKeyFile, s.cfg.RelayKeyFile} {
		if _, err := cakey.CreateFile(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(s.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return s
}

func newAnchor(t *testing.T) policydoc.Anchor {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return policydoc.Anchor{
		Keys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))}, Threshold: 1,
		Version: 1, Hash: "sha256:" + strings.Repeat("0", 64),
	}
}

func (s *setup) anchor(t *testing.T) {
	t.Helper()
	if err := followerstore.New(filepath.Join(s.cfg.StateDir, headName)).WriteAnchor(t.Context(), newAnchor(t)); err != nil {
		t.Fatal(err)
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
