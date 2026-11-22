package spool

import (
	"os/exec"
	"strings"
	"testing"
)

func isNetwork(path string) bool {
	return path == "net" || strings.HasPrefix(path, "net/") || path == "crypto/tls" || path == "log/syslog" ||
		strings.HasPrefix(path, "golang.org/x/net")
}

func TestSpoolDependsOnNoNetworkPackage(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
			cmd.Env = append(cmd.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			deps := strings.Fields(string(out))
			if len(deps) < 20 {
				t.Fatalf("go list named %d packages, which is too few to be the dependency list", len(deps))
			}
			for _, d := range deps {
				if isNetwork(d) {
					t.Errorf("the spool depends on %s", d)
				}
			}
		})
	}
}
