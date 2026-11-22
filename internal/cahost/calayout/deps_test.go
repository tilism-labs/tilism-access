package calayout

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/tilism-labs/tilism-access/"

var forbidden = []string{
	module + "internal/cacmd",
	module + "internal/tpmkey",
	module + "internal/daemon",
	"github.com/google/go-tpm",
}

func TestCalayoutLinksNoCAOrTPMCode(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{{"darwin", "arm64"}, {"linux", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			deps := strings.Fields(string(out))
			if len(deps) == 0 || deps[len(deps)-1] != module+"internal/cahost/calayout" || !strings.Contains(string(out), module+"internal/client/localstate\n") {
				t.Fatalf("go list returned %d packages, which do not look like the dependencies of calayout", len(deps))
			}
			for _, d := range deps {
				for _, bad := range forbidden {
					if strings.HasPrefix(d, bad) {
						t.Errorf("calayout links %s", d)
					}
				}
			}
		})
	}
}
