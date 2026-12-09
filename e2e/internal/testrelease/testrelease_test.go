package testrelease_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestBuiltReleaseVerifiesUnderItsOwnKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "release")
	if err := testrelease.Build(t.Context(), dir, testrelease.Options{Signer: signer, BuildNote: "t"}); err != nil {
		t.Fatal(err)
	}

	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, sshsigtest.ScratchDir(t))
	if err != nil {
		t.Fatal(err)
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	keys, err := release.Keys(string(pub))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := release.Verify(t.Context(), v, keys, dir, testrelease.Target(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rel.Files {
		got = append(got, f.Name)
	}
	want := []string{
		"install.sh", "tilism-access.cron", "tlmaccess-apply-linux-amd64", "tlmaccess-apply.path", "tlmaccess-apply.service",
		"tlmaccess-apply.timer", "tlmaccess-ca-linux-amd64", "tlmaccess-ca.service", "tlmaccess-syncd-linux-amd64", "tlmaccess-syncd.service", "tlmaccess-syncd.sysvinit", "uninstall.sh",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the release lists %v, want %v", got, want)
	}

	apply, err := os.ReadFile(filepath.Join(dir, "tlmaccess-apply-linux-amd64")) //nolint:gosec // G304: a file of the release that this test built
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(apply, bytes.TrimSpace(pub)) {
		t.Error("tlmaccess-apply does not carry the signer's key, so it would not verify a release signed by it")
	}

	cli := filepath.Join(t.TempDir(), testrelease.TilismFile)
	if err := testrelease.BuildTilism(t.Context(), cli, signer); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cli) //nolint:gosec // G304: the binary that this test built
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, bytes.TrimSpace(pub)) {
		t.Error("tilism does not carry the signer's key, so it would not verify the release that a journey installs")
	}
	if err := testrelease.BuildTilism(t.Context(), cli, signer); err == nil {
		t.Error("BuildTilism wrote over a file that was there")
	}
}
