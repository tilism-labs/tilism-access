package enroltest

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func ReleaseFiles(t release.Target) map[string]string {
	files := map[string]string{
		"tlmaccess-apply-" + t.String(): "the apply binary for " + t.String(),
		"tlmaccess-syncd-" + t.String(): "the sync binary for " + t.String(),
		"install.sh":                    "#!/bin/sh\nthe install script\n",
		"uninstall.sh":                  "#!/bin/sh\nthe uninstall script\n",
		"tlmaccess-apply.service":       "the apply unit\n",
	}
	if t.GOOS == "linux" {
		files["tlmaccess-ca-"+t.String()] = "the CA binary for " + t.String()
	}
	return files
}

// WriteRelease writes a release for target to a new directory, with a release.pub that holds signer's own key, as a release
// carries its own key.
func WriteRelease(t *testing.T, target release.Target, signer ssh.Signer) string {
	t.Helper()
	dir := t.TempDir()
	files := ReleaseFiles(target)
	var sums strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		Write(t, filepath.Join(dir, name), files[name])
		sum := sha256.Sum256([]byte(files[name]))
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	sig, err := sshsig.Sign(signer, release.Namespace, []byte(sums.String()))
	if err != nil {
		t.Fatal(err)
	}
	Write(t, filepath.Join(dir, release.SumsName), sums.String())
	Write(t, filepath.Join(dir, release.SigName), string(sig))
	Write(t, filepath.Join(dir, release.PubName), string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return dir
}
