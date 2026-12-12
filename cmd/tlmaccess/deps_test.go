package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const (
	module   = "github.com/tilism-labs/tlmaccess/"
	hostRoot = module + "internal/host/"
)

// hostAllowed are the only packages under internal/host that the owner's tool may link. Host code is built and tested
// only for Linux and FreeBSD, so any other package that reaches the tool breaks its build for the Mac.
var hostAllowed = map[string]string{
	"internal/host/platform":                "the profile types and the root-run paths of an OS, which a scan reads",
	"internal/host/platform/linux":          "Linux's profile data, and the list of sshd's executables",
	"internal/host/platform/freebsd":        "FreeBSD's profile data",
	"internal/host/regfile":                 "linked by the Linux platform",
	"internal/host/rootowned":               "linked by the Linux platform",
	"internal/host/rootowned/internal/seam": "rootowned's own uid set",
	"internal/host/spool/wire":              "the push and its envelope, which the tool writes; it links only canon",
	"internal/host/spool/pushanswer":        "the answer to a push, which the tool reads",
}

// formatPackages are the spool's packages that hold formats and none of its directory code. Through them the tool must
// never reach the spool's root-owned checks or golang.org/x/sys, whose unix files do not build for every platform the
// tool ships for.
var formatPackages = []string{"internal/host/spool/wire", "internal/host/spool/pushanswer"}

// hostCode is what a format package must not link: the spool itself, the root-owned checks, and golang.org/x/sys.
func hostCode(path string) bool {
	return path == hostRoot+"spool" || path == hostRoot+"rootowned" || strings.HasPrefix(path, "golang.org/x/sys")
}

func hostViolations(deps []string) (bad []string) {
	for _, d := range deps {
		if strings.HasPrefix(d, hostRoot) && hostAllowed[strings.TrimPrefix(d, module)] == "" {
			bad = append(bad, d)
		}
	}
	return bad
}

// The list is read per platform that the tool ships for, with cgo off as the Makefile builds it, because build
// constraints change the import graph.
func TestTheCLILinksOnlyTheHostPackagesOnItsAllowlist(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{{"darwin", "arm64"}, {"linux", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			deps := strings.Fields(string(out))
			// An empty or partial list would pass the check, so it must hold the tool and a package that only it links.
			if len(deps) == 0 || deps[len(deps)-1] != module+"cmd/tlmaccess" || !strings.Contains(string(out), module+"internal/client/scan\n") {
				t.Fatalf("go list returned %d packages, which do not look like the dependencies of tlmaccess", len(deps))
			}
			for _, d := range hostViolations(deps) {
				t.Errorf("tlmaccess links %s, which is host code that is not on the allowlist", d)
			}
		})
	}
}

// A format package that links the spool, the root-owned checks or x/sys would bring them into the tool through the
// allowlist, which names the format package and not what it links.
func TestTheFormatPackagesLinkNoSpoolRootOwnedOrSysCode(t *testing.T) {
	for _, pkg := range formatPackages {
		for _, target := range []struct{ goos, goarch string }{{"darwin", "arm64"}, {"linux", "amd64"}} {
			t.Run(pkg+" "+target.goos+"/"+target.goarch, func(t *testing.T) {
				cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
				cmd.Dir = "../../" + pkg
				cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("go list: %v", err)
				}
				deps := strings.Fields(string(out))
				// An empty list would pass the check, so it must end in the package and hold canon, which both link.
				if len(deps) == 0 || deps[len(deps)-1] != module+pkg || !strings.Contains(string(out), module+"internal/canon\n") {
					t.Fatalf("go list returned %d packages, which do not look like the dependencies of %s", len(deps), pkg)
				}
				for _, d := range deps {
					if hostCode(d) {
						t.Errorf("%s links %s", pkg, d)
					}
				}
			})
		}
	}
}
