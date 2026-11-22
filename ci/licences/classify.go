package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/licensecheck"
)

// minCoverage is the share of a licence file, in percent, that must match known licence texts before the file counts as
// identified. Lower coverage means the file holds text the classifier does not know, and a human has to read it.
const minCoverage = 90

const maxLicenceFile = 1 << 20

// licenceFileRe matches the file names modules use for licence text. NOTICE and PATENTS are not licence texts.
var licenceFileRe = regexp.MustCompile(`(?i)^(?:(?:un)?licen[cs]e|copying|(?:mit|bsd|apache)[-_]licen[cs]e)(?:[-._].*)?$`)

// result is the verdict for one module: problem is empty when it passes, and excused is the reason of the exception
// that let a low-coverage licence file through.
type result struct {
	module   module
	licences []string
	problem  string
	excused  string
}

type scanned struct {
	coverage licensecheck.Coverage
	sha256   string
}

// isCopyleft reports whether a licensecheck ID names GPL, LGPL or AGPL, including exception variants such as
// GPL-2.0-with-classpath-exception.
func isCopyleft(id string) bool {
	return strings.Contains(strings.ToUpper(id), "GPL")
}

// check passes a module only when every licence file is identified and none is GPL, LGPL or AGPL, and a dual-licensed
// module that offers a GPL option fails too. An exception excuses only the coverage rule, never copyleft.
func check(mods []module, exceptions []exception, ownGraph bool) ([]result, error) {
	results := make([]result, 0, len(mods))
	used := make([]bool, len(exceptions))
	for _, m := range mods {
		var ex *exception
		for i, e := range exceptions {
			if e.covers(m) {
				ex, used[i] = &e, true
				break
			}
		}
		r, err := checkModule(m, ex)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	for i, e := range exceptions {
		if ownGraph && !used[i] {
			results = append(results, result{
				module:   module{path: e.module, version: e.version},
				licences: []string{"no such module"},
				problem:  "the exception names a module version that is not in the build graph, so remove it",
			})
		}
	}
	return results, nil
}

func checkModule(m module, ex *exception) (result, error) {
	r := result{module: m}
	if m.root == "" {
		r.problem = "module source is not in the module cache, so its licence cannot be read"
		r.licences = []string{"unidentified"}
		return r, nil
	}
	files, err := licenceFiles(m)
	if err != nil {
		return result{}, err
	}
	if len(files) == 0 {
		r.problem = "no licence file found"
		r.licences = []string{"unidentified"}
		return r, nil
	}

	ids := map[string]bool{}
	var problems []string
	for _, f := range files {
		sc, err := scanFile(f)
		if err != nil {
			return result{}, err
		}
		rel, relErr := filepath.Rel(m.root, f)
		if relErr != nil {
			rel = f
		}
		for _, match := range sc.coverage.Match {
			ids[match.ID] = true
			if isCopyleft(match.ID) {
				problems = append(problems, fmt.Sprintf("%s is %s, which is copyleft", rel, match.ID))
			}
		}
		if sc.coverage.Percent >= minCoverage {
			continue
		}
		// An exception pins a single file, because a second file would be text its hash does not cover.
		if ex != nil && len(files) == 1 && ex.pins(sc) {
			r.excused = ex.reason
			continue
		}
		problem := fmt.Sprintf("%s is not identified (%.0f%% matches known licences, need %d%%)", rel, sc.coverage.Percent, minCoverage)
		if ex != nil {
			problem += fmt.Sprintf("; the exception for this version does not apply, because the file is sha256 %s matching %q", sc.sha256, matchedSet(sc.coverage))
		}
		problems = append(problems, problem)
		ids["unidentified"] = true
	}
	r.licences = sortedKeys(ids)
	r.problem = strings.Join(problems, "; ")
	return r, nil
}

// licenceFiles returns the licence files in each package directory and in every directory above it up to the module
// root, as pkg.go.dev does, so a licence kept in a subdirectory is not missed.
func licenceFiles(m module) ([]string, error) {
	seenDir := map[string]bool{}
	var files []string
	for d := range m.dirs {
		for !seenDir[d] {
			seenDir[d] = true
			found, err := licenceFilesIn(d)
			if err != nil {
				return nil, err
			}
			files = append(files, found...)
			rel, err := filepath.Rel(m.root, d)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				break
			}
			d = filepath.Dir(d)
		}
	}
	// The root is checked even when no package sits directly in it.
	if !seenDir[m.root] {
		found, err := licenceFilesIn(m.root)
		if err != nil {
			return nil, err
		}
		files = append(files, found...)
	}
	slices.Sort(files)
	return files, nil
}

func licenceFilesIn(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if e.Type().IsRegular() && licenceFileRe.MatchString(e.Name()) {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files, nil
}

// scanFile classifies the first maxLicenceFile bytes of a file and hashes those same bytes, so an exception pins
// what was classified.
func scanFile(path string) (scanned, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from the listing of a module the go command resolved
	if err != nil {
		return scanned{}, fmt.Errorf("open licence file: %w", err)
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, maxLicenceFile))
	if err != nil {
		return scanned{}, fmt.Errorf("read %s: %w", path, err)
	}
	sum := sha256.Sum256(text)
	return scanned{coverage: licensecheck.Scan(text), sha256: hex.EncodeToString(sum[:])}, nil
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
