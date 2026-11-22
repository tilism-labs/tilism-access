package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
)

type module struct {
	path    string
	version string
	root    string
	dirs    map[string]bool
}

type pkg struct {
	Dir      string
	Standard bool
	Module   *struct {
		Path    string
		Version string
		Dir     string
		Main    bool
	}
}

// listPackages returns every package that building and testing the module needs for one platform, including packages
// that failed to load, so a dependency cannot hide behind a build error.
func listPackages(ctx context.Context, root, goos, goarch string) ([]pkg, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-e", "-deps", "-test", "-json=Dir,Standard,Module", "./...")
	cmd.Dir = root
	// Host binaries build without cgo, so the graph is the one those binaries ship.
	cmd.Env = append(cmd.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list for %s/%s: %w: %s", goos, goarch, err, bytes.TrimSpace(stderr.Bytes()))
	}
	dec := json.NewDecoder(&stdout)
	var pkgs []pkg
	for {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			if errors.Is(err, io.EOF) {
				return pkgs, nil
			}
			return nil, fmt.Errorf("parse go list output for %s/%s: %w", goos, goarch, err)
		}
		pkgs = append(pkgs, p)
	}
}

// openModule is the main module path of this repository, the only graph the pinned exceptions describe.
const openModule = "github.com/tilism-labs/tilism-access"

func mainModulePath(pkgs []pkg) string {
	for _, p := range pkgs {
		if p.Module != nil && p.Module.Main {
			return p.Module.Path
		}
	}
	return ""
}

func groupModules(pkgs []pkg) []module {
	byKey := map[string]*module{}
	for _, p := range pkgs {
		if p.Standard || p.Module == nil || p.Module.Main {
			continue
		}
		key := p.Module.Path + "@" + p.Module.Version
		m, ok := byKey[key]
		if !ok {
			m = &module{path: p.Module.Path, version: p.Module.Version, root: p.Module.Dir, dirs: map[string]bool{}}
			byKey[key] = m
		}
		if p.Dir != "" {
			m.dirs[p.Dir] = true
		}
	}
	mods := make([]module, 0, len(byKey))
	for _, m := range byKey {
		mods = append(mods, *m)
	}
	slices.SortFunc(mods, func(a, b module) int {
		return strings.Compare(a.path+"@"+a.version, b.path+"@"+b.version)
	})
	return mods
}
