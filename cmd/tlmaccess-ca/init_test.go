package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func anchorOf(t *testing.T, version uint64) policydoc.Anchor {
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
		Version: version, Hash: "sha256:" + strings.Repeat("0", 64),
	}
}

func TestInitMakesTheKeysForAnAnchorAndRefusesOneBehindTheRecord(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := cacmd.Config{
		CoordinatorURL: "https://127.0.0.1:1", CoordinatorPin: svc.LeafPin([]byte("a certificate")).String(),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", KeyCustody: cacmd.CustodyFile,
		CAKeyFile: filepath.Join(state, "ca.key"), RelayKeyFile: filepath.Join(state, "relay.key"), StateDir: state,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ca.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := followerstore.New(filepath.Join(state, "head.json")).WriteAnchor(t.Context(), anchorOf(t, 5)); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name    string
		version uint64
		want    error
	}{
		{"an anchor behind the record's", 1, policydoc.ErrChain},
		{"an anchor ahead of it", 6, nil},
	} {
		stdin, err := json.Marshal(anchorOf(t, row.version))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = initialise(t.Context(), path, bytes.NewReader(stdin), &out)
		if !errors.Is(err, row.want) {
			t.Fatalf("%s: initialise = %v, want %v", row.name, err, row.want)
		}
		_, statErr := os.Stat(cfg.CAKeyFile)
		switch {
		case row.want != nil && (out.Len() != 0 || statErr == nil):
			t.Errorf("%s: printed %d bytes, and the CA key file exists: %v", row.name, out.Len(), statErr == nil)
		case row.want == nil:
			if _, err := cacmd.ParseKeys(out.Bytes()); err != nil {
				t.Errorf("%s: the output is not the 2 key lines: %v", row.name, err)
			}
		}
	}
}
