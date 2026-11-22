package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("testdata", name+".txt")
	if name == "Apache-2.0" {
		path = filepath.Join("..", "..", "LICENSE")
	}
	b, err := os.ReadFile(path) //nolint:gosec // path is built from the constant names the tests pass
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func rootGoMod(module string) string {
	return "module " + module + "\n\ngo 1.27.0\n\nrequire example.com/dep v0.0.0\n\nreplace example.com/dep => ./dep\n"
}

func newRoot(t *testing.T, rootFiles, depFiles map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":  rootGoMod("example.com/root"),
		"main.go": "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n",
	}
	for k, v := range rootFiles {
		files[k] = v
	}
	writeFiles(t, root, files)
	dep := map[string]string{
		"go.mod": "module example.com/dep\n\ngo 1.27.0\n",
		"dep.go": "package dep\n",
	}
	for k, v := range depFiles {
		dep[k] = v
	}
	writeFiles(t, filepath.Join(root, "dep"), dep)
	return root
}

func runCheck(t *testing.T, root string, platforms ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runWithExceptions(t, root, nil, platforms...)
}

func runWithExceptions(t *testing.T, root string, exceptions []exception, platforms ...string) (code int, stdout, stderr string) {
	t.Helper()
	if len(platforms) == 0 {
		platforms = []string{"linux/amd64"}
	}
	var out, errb bytes.Buffer
	code = run(append([]string{"-root", root}, platforms...), &out, &errb, exceptions)
	return code, out.String(), errb.String()
}

func TestRunPassesAndSaysSoWhenThereAreNoThirdPartyModules(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":  "module example.com/root\n\ngo 1.27.0\n",
		"main.go": "package main\n\nfunc main() {}\n",
	})
	code, stdout, stderr := runCheck(t, root)
	if code != 0 {
		t.Fatalf("exit %d, want 0; stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "no third-party modules in the build graph") {
		t.Errorf("stdout does not say the list is empty: %q", stdout)
	}
}

func TestRunPassesPermissiveLicencesAndListsThem(t *testing.T) {
	for _, name := range []string{"MIT", "Apache-2.0"} {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t, nil, map[string]string{"LICENSE": fixture(t, name)})
			code, stdout, stderr := runCheck(t, root)
			if code != 0 {
				t.Fatalf("exit %d, want 0; stdout: %s stderr: %s", code, stdout, stderr)
			}
			if want := "ok   example.com/dep@v0.0.0  " + name; !strings.Contains(stdout, want) {
				t.Errorf("stdout lacks %q: %q", want, stdout)
			}
		})
	}
}

func TestRunFailsOnGPLLGPLAndAGPL(t *testing.T) {
	for name, id := range map[string]string{
		"GPL-3.0":  "GPL-3.0-or-later",
		"LGPL-3.0": "LGPL-3.0-or-later",
		"AGPL-3.0": "AGPL-3.0-or-later",
	} {
		t.Run(name, func(t *testing.T) {
			root := newRoot(t, nil, map[string]string{"LICENSE": fixture(t, name)})
			code, stdout, stderr := runCheck(t, root)
			if code != exitFail {
				t.Fatalf("exit %d, want %d; stdout: %s stderr: %s", code, exitFail, stdout, stderr)
			}
			if want := "LICENSE is " + id + ", which is copyleft"; !strings.Contains(stderr, want) {
				t.Errorf("stderr lacks %q: %q", want, stderr)
			}
		})
	}
}

func TestRunFailsWhenALicenceFileIsNotIdentified(t *testing.T) {
	root := newRoot(t, nil, map[string]string{"LICENSE": fixture(t, "custom")})
	code, _, stderr := runCheck(t, root)
	if code != exitFail {
		t.Fatalf("exit %d, want %d; stderr: %s", code, exitFail, stderr)
	}
	if !strings.Contains(stderr, "is not identified") {
		t.Errorf("stderr does not say the licence is unidentified: %q", stderr)
	}
}

func TestRunFailsWhenAModuleHasNoLicenceFile(t *testing.T) {
	root := newRoot(t, nil, nil)
	code, _, stderr := runCheck(t, root)
	if code != exitFail {
		t.Fatalf("exit %d, want %d; stderr: %s", code, exitFail, stderr)
	}
	if !strings.Contains(stderr, "no licence file found") {
		t.Errorf("stderr does not say the licence file is missing: %q", stderr)
	}
}

func TestRunFailsWhenOnlyASubdirectoryHoldsTheCopyleftLicence(t *testing.T) {
	root := newRoot(t,
		map[string]string{"main.go": "package main\n\nimport _ \"example.com/dep/sub\"\n\nfunc main() {}\n"},
		map[string]string{
			"LICENSE":     fixture(t, "MIT"),
			"sub/sub.go":  "package sub\n",
			"sub/LICENSE": fixture(t, "GPL-3.0"),
		})
	code, _, stderr := runCheck(t, root)
	if code != exitFail {
		t.Fatalf("exit %d, want %d; stderr: %s", code, exitFail, stderr)
	}
	if !strings.Contains(stderr, "sub/LICENSE is GPL-3.0-or-later") {
		t.Errorf("stderr does not point at the subdirectory licence: %q", stderr)
	}
}

func TestRunFailsWhenOnlyATestImportsTheCopyleftModule(t *testing.T) {
	root := newRoot(t,
		map[string]string{
			"main.go":      "package main\n\nfunc main() {}\n",
			"main_test.go": "package main\n\nimport (\n\t\"testing\"\n\n\t_ \"example.com/dep\"\n)\n\nfunc TestX(*testing.T) {}\n",
		},
		map[string]string{"LICENSE": fixture(t, "GPL-3.0")})
	code, _, stderr := runCheck(t, root)
	if code != exitFail {
		t.Fatalf("exit %d, want %d; stderr: %s", code, exitFail, stderr)
	}
}

func TestRunFailsOnlyForThePlatformThatImportsTheCopyleftModule(t *testing.T) {
	root := newRoot(t,
		map[string]string{
			"main.go":        "package main\n\nfunc main() {}\n",
			"dep_freebsd.go": "package main\n\nimport _ \"example.com/dep\"\n",
		},
		map[string]string{"LICENSE": fixture(t, "GPL-3.0")})
	if code, _, stderr := runCheck(t, root, "linux/amd64"); code != 0 {
		t.Errorf("linux/amd64: exit %d, want 0; stderr: %s", code, stderr)
	}
	if code, _, _ := runCheck(t, root, "linux/amd64", "freebsd/amd64"); code != exitFail {
		t.Errorf("linux/amd64 and freebsd/amd64: exit %d, want %d", code, exitFail)
	}
}

func TestExceptionsExcuseOnlyThePinnedFileAndNeverCopyleft(t *testing.T) {
	mit := fixture(t, "MIT")
	// MIT followed by a custom term is 86% known text, under minCoverage.
	partial := mit + "\n" + fixture(t, "custom")
	withGPL := mit + "\n" + fixture(t, "GPL-3.0")
	pin := func(module, text, set string) exception {
		sum := sha256.Sum256([]byte(text))
		return exception{module: module, version: "v0.0.0", sha256: hex.EncodeToString(sum[:]), licences: set, reason: "reviewed"}
	}
	const dep = "example.com/dep"
	for _, tc := range []struct {
		name       string
		licence    string
		entries    []exception
		wantCode   int
		want       string
		mainModule string
	}{
		{"a pinned file passes and the report names the exception", partial, []exception{pin(dep, partial, "MIT")}, 0,
			"ok   example.com/dep@v0.0.0  MIT (exception: reviewed)", ""},
		{"a file 1 byte off the pinned one fails", strings.Replace(partial, "postcard", "postcarD", 1), []exception{pin(dep, partial, "MIT")}, exitFail,
			"does not apply", ""},
		{"a pinned file whose matched licences differ fails", partial, []exception{pin(dep, partial, "Apache-2.0+MIT")}, exitFail,
			"does not apply", ""},
		{"a file under the coverage threshold fails without an entry", partial, nil, exitFail,
			"is not identified", ""},
		{"a GPL text fails even when pinned", withGPL, []exception{pin(dep, withGPL, "GPL-3.0-or-later+MIT")}, exitFail,
			"LICENSE is GPL-3.0-or-later, which is copyleft", ""},
		{"an entry for a module outside the open repo's build graph fails", mit, []exception{pin("example.com/gone", mit, "MIT")}, exitFail,
			"example.com/gone@v0.0.0: the exception names a module version that is not in the build graph", openModule},
		{"an entry for a module outside an importer's build graph passes", mit, []exception{pin("example.com/gone", mit, "MIT")}, 0,
			"licences: 1 modules, none copyleft or unidentified", "example.com/importer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newRoot(t, map[string]string{"go.mod": rootGoMod(cmp.Or(tc.mainModule, "example.com/root"))},
				map[string]string{"LICENSE": tc.licence})
			code, stdout, stderr := runWithExceptions(t, root, tc.entries)
			if code != tc.wantCode || !strings.Contains(stdout+stderr, tc.want) {
				t.Errorf("exit %d, want %d, and output containing %q; stdout: %s stderr: %s", code, tc.wantCode, tc.want, stdout, stderr)
			}
		})
	}
}

func TestRunRejectsMissingOrMalformedPlatforms(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-root", t.TempDir()}, &out, &errb, nil); code != exitError {
		t.Errorf("no platform: exit %d, want %d", code, exitError)
	}
	if code := run([]string{"-root", t.TempDir(), "linux"}, &out, &errb, nil); code != exitError {
		t.Errorf("malformed platform: exit %d, want %d", code, exitError)
	}
}

func TestIsCopyleftMatchesTheGPLFamilyAndNothingElse(t *testing.T) {
	for id, want := range map[string]bool{
		"GPL-2.0": true, "GPL-3.0": true, "LGPL-2.1": true, "LGPL-3.0": true, "AGPL-3.0": true,
		"GPL-2.0-with-classpath-exception": true,
		"MIT":                              false, "Apache-2.0": false, "BSD-3-Clause": false, "MPL-2.0": false,
	} {
		if got := isCopyleft(id); got != want {
			t.Errorf("isCopyleft(%q) = %v, want %v", id, got, want)
		}
	}
}
