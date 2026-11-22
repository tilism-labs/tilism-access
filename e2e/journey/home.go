package journey

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const homeProbeDir = "probe"

// Home is a new, short, private (0700) directory for the home of a [Tilism] child, which keeps unix sockets there. It is
// never under the shared temporary directory, because the verifier that a child runs in its home refuses a scratch directory
// with a group- or world-writable ancestor.
func Home(t testing.TB) string {
	t.Helper()
	base, err := homeBase(os.Getenv, os.UserHomeDir)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := makeHome(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// homeBase is the directory that [Home] makes the home in: $XDG_RUNTIME_DIR when it is an absolute path, which logind makes
// private to the user and short, and otherwise the user's home directory.
func homeBase(getenv func(string) string, userHome func() (string, error)) (string, error) {
	if dir := getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(dir) {
		return dir, nil
	}
	dir, err := userHome()
	if err != nil {
		return "", fmt.Errorf("journey: XDG_RUNTIME_DIR is not an absolute path, and the user's home directory is not known either: %w", err)
	}
	return dir, nil
}

// makeHome makes a 0700 directory in base and probes the verifier in it. It removes the directory when the probe fails.
func makeHome(ctx context.Context, base string) (string, error) {
	dir, err := os.MkdirTemp(base, "jh-")
	if err != nil {
		return "", fmt.Errorf("journey: make a home in %s: %w", base, err)
	}
	if err := probeVerifier(ctx, dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("journey: the home %s (%d bytes) is not one that tilism's signature check accepts: %w", dir, len(dir), err)
	}
	return dir, nil
}

// probeVerifier starts the OpenSSH verifier with a scratch directory in dir, which makes it check dir's ancestors and run its
// own probe of ssh-keygen.
func probeVerifier(ctx context.Context, dir string) error {
	keygen, err := exec.LookPath("ssh-keygen")
	if err == nil {
		keygen, err = filepath.Abs(keygen)
	}
	if err != nil {
		return err
	}
	scratch := filepath.Join(dir, homeProbeDir)
	if err := os.Mkdir(scratch, 0o700); err != nil {
		return err
	}
	_, err = sshsig.NewOpenSSHVerifier(ctx, keygen, scratch)
	return err
}
