//go:build unix

package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var thisTarget = release.Target{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}

func releaseFiles() []string {
	return []string{"install.sh", "tlmaccess-apply-" + thisTarget.String(), "tlmaccess-ca-" + thisTarget.String(), "tlmaccess-syncd-" + thisTarget.String(), "uninstall.sh"}
}

func (r *rig) release(s ssh.Signer) string {
	r.t.Helper()
	r.verifier = realVerifier(r.t)
	dir := r.t.TempDir()
	var sums strings.Builder
	for _, name := range releaseFiles() {
		r.write(filepath.Join(dir, name), "the bytes of "+name)
		h := sha256.Sum256([]byte("the bytes of " + name))
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + name + "\n")
	}
	sig, err := sshsig.Sign(s, release.Namespace, []byte(sums.String()))
	must(r.t, err)
	r.write(filepath.Join(dir, release.SumsName), sums.String())
	r.write(filepath.Join(dir, release.SigName), string(sig))
	return dir
}

func p384Signer(name string) ssh.Signer { return sshsigtest.P384("host cmd test key " + name) }

func bundledKey(s ssh.Signer) string { return keyLine(s.PublicKey()) + "\n" }

func TestVerifyReleasePrintsTheFilesOfAReleaseTheBinaryKeySigned(t *testing.T) {
	r := newRig(t)
	r.releaseKey = bundledKey(p384Signer("release"))
	dir := r.release(p384Signer("release"))
	want := `{"files":["` + strings.Join(releaseFiles(), `","`) + `"],"target":"` + thisTarget.String() + `","v":1}` + "\n"
	if code := r.run("", "verify-release", dir); code != exitOK || r.out.String() != want {
		t.Errorf("verify-release exited %d printing %q (%s); want 0 and %q", code, r.out.String(), r.errOut.String(), want)
	}
}

func TestVerifyReleaseTrustsOnlyTheKeyInTheBinary(t *testing.T) {
	r := newRig(t)
	r.releaseKey = bundledKey(p384Signer("another"))
	dir := r.release(p384Signer("release"))
	r.write(filepath.Join(dir, "release.pub"), bundledKey(p384Signer("release")))
	if code := r.run("", "verify-release", dir); code != exitFail || r.out.String() != "" || !strings.Contains(r.errOut.String(), "signing key is not trusted") {
		t.Errorf("verify-release exited %d printing %q (%s); want 1, nothing, and the signing key refused", code, r.out.String(), r.errOut.String())
	}
}

func TestVerifyReleaseRefusesAFileOthersCanWrite(t *testing.T) {
	r := newRig(t)
	r.releaseKey = bundledKey(p384Signer("release"))
	dir := r.release(p384Signer("release"))
	if err := os.Chmod(filepath.Join(dir, "install.sh"), 0o664); err != nil { //nolint:gosec // G302: group-writable is the fixture
		t.Fatal(err)
	}
	if code := r.run("", "verify-release", dir); code != exitFail || !strings.Contains(r.errOut.String(), `"install.sh" is not root-owned`) {
		t.Errorf("verify-release exited %d with %q; want 1 and the file named", code, r.errOut.String())
	}
}

func TestVerifyReleaseRefusesWithoutTheKeyOrTheState(t *testing.T) {
	for _, c := range []struct {
		name string
		keys string
		drop string
		want string
	}{
		{"a binary with no release key", "# no key yet\n", "", "no release key"},
		{"a server with no state directory", bundledKey(p384Signer("release")), "state", "no Tilism Access state"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			dir := r.release(p384Signer("release"))
			r.releaseKey = c.keys
			if c.drop != "" {
				must(t, os.Remove(r.path(c.drop)))
			}
			if code := r.run("", "verify-release", dir); code != exitFail || !strings.Contains(r.errOut.String(), c.want) {
				t.Errorf("verify-release exited %d with %q; want 1 and %q", code, r.errOut.String(), c.want)
			}
		})
	}
}
