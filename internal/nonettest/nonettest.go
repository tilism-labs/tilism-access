// Package nonettest is the dependency guard of the packages that root-run tlmaccess-apply imports, and only _test.go files
// import it. It runs `go list`, so it stays outside internal/host, whose non-test code may not start a process.
package nonettest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// banned lists the network client packages, and the prefix of every x/net package is banned with it. It cannot ban
// every client: golang.org/x/crypto/ssh, which apply needs, carries ssh.Dial over package net, so only the kernel
// network denial of the one-shots' systemd-run confinement holds them off the network.
var banned = map[string]bool{"crypto/tls": true, "net/http": true, "net/rpc": true, "net/smtp": true, "log/syslog": true}

// NoNetworkClientImports fails t for each of the 3 platforms of the host if the package in the working directory depends on a
// network client package. witness must be a package that the package certainly uses, because an empty or wrong list would
// pass the loop.
func NoNetworkClientImports(t *testing.T, witness string) {
	t.Helper()
	eachDependency(t, witness, func(t *testing.T, d string) {
		if banned[d] || strings.HasPrefix(d, "golang.org/x/net") {
			t.Errorf("imports %s", d)
		}
	})
}

// NoDependencyOn fails t for each of the 3 platforms of the host if the package in the working directory depends on one
// of denied or on a package under it by import path. witness must be a package that the package certainly uses, because
// an empty or wrong list would pass the loop.
func NoDependencyOn(t *testing.T, witness string, denied ...string) {
	t.Helper()
	eachDependency(t, witness, func(t *testing.T, d string) {
		for _, p := range denied {
			if under(d, p) {
				t.Errorf("depends on %s, which is under %s", d, p)
			}
		}
	})
}

// NoSocketImports fails t for each of the 3 platforms of the host if the non-test files of the package in the working
// directory directly import net, any net/... package, syscall or golang.org/x/sys/unix. witness must be a package that
// it certainly imports directly, because an empty or wrong list would pass the loop.
func NoSocketImports(t *testing.T, witness string) {
	t.Helper()
	eachTarget(t, func(t *testing.T, pkgs []listed) {
		imports := rootOf(t, pkgs).Imports
		requireWitness(t, witness, imports)
		for _, d := range imports {
			if d == "net" || strings.HasPrefix(d, "net/") || d == "syscall" || d == "golang.org/x/sys/unix" {
				t.Errorf("imports %s", d)
			}
		}
	})
}

// OnlyReviewedThirdPartyImportNet fails t for each of the 3 platforms of the host if a package from outside this module
// and the standard library imports package net and is not in reviewed, a list of full import paths. The source guard
// reads only this module's code, so a dependency's use of net is named here once a person has read it.
func OnlyReviewedThirdPartyImportNet(t *testing.T, reviewed ...string) {
	t.Helper()
	eachTarget(t, func(t *testing.T, pkgs []listed) {
		for _, p := range unreviewedNetImporters(pkgs, reviewed) {
			t.Errorf("%s imports net and is not reviewed", p)
		}
	})
}

type listed struct {
	ImportPath string
	Standard   bool
	DepOnly    bool
	Dir        string
	GoFiles    []string
	Imports    []string
	Module     *struct {
		Path string
		Main bool
	}
}

func (p listed) inModule() bool { return p.Module != nil && p.Module.Main }

func under(d, p string) bool { return d == p || strings.HasPrefix(d, p+"/") }

func unreviewedNetImporters(pkgs []listed, reviewed []string) []string {
	var out []string
	for _, p := range pkgs {
		if !p.Standard && !p.inModule() && slices.Contains(p.Imports, "net") && !slices.Contains(reviewed, p.ImportPath) {
			out = append(out, p.ImportPath)
		}
	}
	return out
}

func eachDependency(t *testing.T, witness string, check func(t *testing.T, pkg string)) {
	t.Helper()
	eachTarget(t, func(t *testing.T, pkgs []listed) {
		paths := make([]string, len(pkgs))
		for i, p := range pkgs {
			paths[i] = p.ImportPath
		}
		requireWitness(t, witness, paths)
		for _, d := range paths {
			check(t, d)
		}
	})
}

func requireWitness(t *testing.T, witness string, pkgs []string) {
	t.Helper()
	if !slices.Contains(pkgs, witness) {
		t.Errorf("go list returned %d packages without %s", len(pkgs), witness)
	}
}

func rootOf(t *testing.T, pkgs []listed) listed {
	t.Helper()
	i := slices.IndexFunc(pkgs, func(p listed) bool { return !p.DepOnly })
	if i < 0 {
		t.Fatal("go list returned no package of its own")
	}
	return pkgs[i]
}

// eachTarget calls check with the records of the package in the working directory and everything it links, for each
// platform of the host. A failed `go list` or an undecodable record is fatal, never a skip, and the command line is a
// literal so that no variable reaches the subprocess.
func eachTarget(t *testing.T, check func(t *testing.T, pkgs []listed)) {
	t.Helper()
	for _, target := range []struct{ goos, goarch string }{{"linux", "amd64"}, {"linux", "arm64"}, {"freebsd", "amd64"}} {
		t.Run(target.goos+"/"+target.goarch, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-json", ".")
			cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH="+target.goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			pkgs, err := decodeList(out)
			if err != nil {
				t.Fatalf("go list: %v", err)
			}
			check(t, pkgs)
		})
	}
}

func decodeList(out []byte) ([]listed, error) {
	var pkgs []listed
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listed
		switch err := dec.Decode(&p); {
		case errors.Is(err, io.EOF):
			return pkgs, nil
		case err != nil:
			return nil, fmt.Errorf("decode: %w", err)
		}
		pkgs = append(pkgs, p)
	}
}
