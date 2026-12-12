package testrelease

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const (
	v1Dir      = "v1"
	v2Dir      = "v2"
	keysDir    = "keys"
	releaseID  = "release"
	otherID    = "other"
	TilismFile = "tlmaccess"
)

// Fixture is what a host test finds beside its binary: 2 releases that differ in bytes, both signed by Release and
// pinning its public key, and Other, a key that no release names. Every key is made fresh for the fixture and signs
// nothing outside it.
type Fixture struct {
	// V1 and V2 are the directories of the releases. A test that installs one copies it first and never installs in
	// place.
	V1, V2         string
	Release, Other ssh.Signer
}

// WriteFixture writes a fixture to dir, which must be empty or not yet exist.
func WriteFixture(ctx context.Context, dir string) error {
	if err := makeEmptyDir(dir); err != nil {
		return err
	}
	signer, err := writeKey(filepath.Join(dir, keysDir), releaseID)
	if err != nil {
		return err
	}
	if _, err := writeKey(filepath.Join(dir, keysDir), otherID); err != nil {
		return err
	}
	for _, v := range []string{v1Dir, v2Dir} {
		if err := Build(ctx, filepath.Join(dir, v), Options{Signer: signer, BuildNote: v}); err != nil {
			return err
		}
	}
	return nil
}

func OpenFixture(dir string) (Fixture, error) {
	f := Fixture{V1: filepath.Join(dir, v1Dir), V2: filepath.Join(dir, v2Dir)}
	var err error
	if f.Release, err = readKey(filepath.Join(dir, keysDir, releaseID)); err != nil {
		return Fixture{}, err
	}
	if f.Other, err = readKey(filepath.Join(dir, keysDir, otherID)); err != nil {
		return Fixture{}, err
	}
	return f, nil
}

func writeKey(dir, name string) (ssh.Signer, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("testrelease: key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("testrelease: key: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: the fixture is read by the account that runs the test
		return nil, fmt.Errorf("testrelease: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, fmt.Errorf("testrelease: %w", err)
	}
	return ssh.NewSignerFromKey(priv)
}

func readKey(path string) (ssh.Signer, error) {
	pemBytes, err := os.ReadFile(path) //nolint:gosec // G304: the path is under the fixture directory that the caller named
	if err != nil {
		return nil, fmt.Errorf("testrelease: %w", err)
	}
	s, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("testrelease: key %s: %w", filepath.Base(path), err)
	}
	return s, nil
}
