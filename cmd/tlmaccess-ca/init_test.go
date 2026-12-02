package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func adminLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestInitReadsTheSeedAndPrintsTheKeysOfTheState(t *testing.T) {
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
	files, err := json.Marshal(cfg.KeyFiles())
	if err != nil {
		t.Fatal(err)
	}
	var made bytes.Buffer
	if err := makeKeys(t.Context(), bytes.NewReader(files), &made); err != nil {
		t.Fatal(err)
	}
	stdin, err := json.Marshal(cacmd.Seed{Keys: []string{adminLine(t)}, Threshold: 1, Expires: 1_800_000_000, Server: "ca1"})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := initialise(t.Context(), path, bytes.NewReader(stdin), &out); err != nil || out.String() != made.String() {
		t.Fatalf("initialise = %v and printed other lines than --keys did", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "seed.json")); err != nil {
		t.Errorf("initialise wrote no seed: %v", err)
	}
}
