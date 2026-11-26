package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/tilism-labs/tilism-access/"

// internalAllowed are the only internal packages that sync may link, because the others read state/, verify, render,
// apply, sign reports, load the host key or run programs, and sync does none of that. The list is an allowlist, so a
// new internal package is kept out until someone adds it here.
var internalAllowed = map[string]string{
	"internal/host/spool":                   "sync's side of the spool, which opens no state/",
	"internal/host/spool/wire":              "the spool's envelope and sealed report, which sync reads and writes",
	"internal/host/rootowned":               "the base directory's ownership check, which only reads",
	"internal/host/rootowned/internal/seam": "rootowned's own uid set",
	"internal/host/syncd":                   "sync itself",
	"internal/canon":                        "the strict canonical JSON decoder and encoder",
	"internal/names":                        "the grammars of names and key lines",
	"internal/capped":                       "the bounded output buffer that pkg/sshsig links",
	"internal/flock":                        "the unlock before close of the spool's sync lock, which opens and runs nothing",
	"internal/sigdoc":                       "the size check and decode of a signed document, which pkg/bundle links",
	"internal/rootgroups":                   "the table of root-path group names that pkg/policydoc links, which reads no file",
	"internal/version":                      "the build ID",
}

func internalViolations(deps []string) (bad []string) {
	for _, d := range deps {
		rel, ok := strings.CutPrefix(d, module)
		if ok && strings.HasPrefix(rel, "internal/") && internalAllowed[rel] == "" {
			bad = append(bad, d)
		}
	}
	return bad
}

// The check reads the dependency list of the binary for each target that it ships for, with cgo off as it is built,
// since build constraints change the import graph.
func TestSyncdLinksOnlyTheInternalPackagesOnItsAllowlist(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			deps := strings.Fields(string(out))
			// An empty or partial list would pass the check, so it must hold the binary and sync's own package.
			if !strings.Contains(string(out), module+"internal/host/syncd\n") || deps[len(deps)-1] != module+"cmd/tlmaccess-syncd" {
				t.Fatalf("go list returned %d packages, which do not look like the dependencies of tlmaccess-syncd", len(deps))
			}
			for _, d := range internalViolations(deps) {
				t.Errorf("tlmaccess-syncd links %s, which is not on the internal allowlist", d)
			}
		})
	}
}
