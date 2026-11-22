package sshsig

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The package is floor code that a root service imports, so it may use only the standard library, x/crypto and
// internal/capped. The check runs for every shipped target, since build constraints change the import graph.
func TestImportsAreTheStandardLibraryAndXCryptoOnly(t *testing.T) {
	const (
		self   = "github.com/tilism-labs/tilism-access/pkg/sshsig"
		capped = "github.com/tilism-labs/tilism-access/internal/capped"
	)
	for _, target := range []struct{ goos, goarch string }{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			var found int
			for _, pkg := range strings.Fields(string(out)) {
				found++
				if pkg != self && pkg != capped && pkg != "golang.org/x/crypto" && !strings.HasPrefix(pkg, "golang.org/x/crypto/") {
					t.Errorf("imports %s, which is neither the standard library, golang.org/x/crypto nor internal/capped", pkg)
				}
			}
			// An empty list would pass the loop above, so the package itself and x/crypto must be in it.
			if found < 2 || !strings.Contains(string(out), "golang.org/x/crypto/ssh") {
				t.Errorf("go list returned %q, which does not look like the dependencies of this package", out)
			}
		})
	}
}
