package repocheck

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var closedModules = []string{"access.tilism.dev/coordinator", "tilism.dev/apps"}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func openTree(t *testing.T) *os.Root {
	t.Helper()
	tree, err := os.OpenRoot(moduleRoot(t))
	if err != nil {
		t.Fatalf("open module root: %v", err)
	}
	t.Cleanup(func() { _ = tree.Close() })
	return tree
}

func git(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // G204: every caller passes literal arguments
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v (the repo checks need a git checkout)", args[0], err)
	}
	return out
}

func TestOpenTreeNeitherImportsNorHoldsAClosedModule(t *testing.T) {
	tree := openTree(t)
	gomod, err := tree.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := moduleRe.FindSubmatch(gomod)
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	openModule := string(m[1])
	var nested []string
	for _, c := range closedModules {
		if dir, ok := strings.CutPrefix(c, openModule+"/"); ok {
			nested = append(nested, dir)
		}
	}
	if len(nested) == 0 {
		t.Logf("no closed module nests under %s, so no directory can hold one", openModule)
	}
	closed := func(p string) bool {
		for _, c := range closedModules {
			if p == c || strings.HasPrefix(p, c+"/") {
				return true
			}
		}
		return false
	}
	var mods int
	for _, rel := range repoFiles(t) {
		for _, dir := range nested {
			if first, _, _ := strings.Cut(rel, "/"); strings.EqualFold(first, dir) {
				t.Errorf("%s sits in %s/, which is the closed module %s/%s", rel, first, openModule, dir)
			}
		}
		if rel == "go.mod" || strings.HasSuffix(rel, "/go.mod") {
			b, err := tree.ReadFile(rel)
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			mods++
			for _, m := range requireRe.FindAllStringSubmatch(string(b), -1) {
				if closed(m[1]) {
					t.Errorf("%s requires closed module %s", rel, m[1])
				}
			}
		}
	}
	imports := goImports(t, tree)
	for rel, paths := range imports {
		for _, p := range paths {
			if closed(p) {
				t.Errorf("%s imports closed package %s", rel, p)
			}
		}
	}
	if len(imports) == 0 || mods == 0 {
		t.Fatalf("parsed %d Go files and %d go.mod files; the check would pass vacuously", len(imports), mods)
	}
}

var testOnlyPackages = []struct{ path, why string }{
	// The in-memory TPM's "private half" is the key's plaintext scalar. A production file that imported it would keep the
	// CA's key in the clear while reporting TPM custody.
	{"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest", "the fake TPM is for _test.go files only"},
	// The pseudo-terminal helper opens /dev/ptmx and imports testing, which no program of ours may link.
	{"github.com/tilism-labs/tilism-access/internal/tty/ttytest", "the pseudo-terminal helper is for _test.go files only"},
	// The largest legal document imports testing, which no program of ours may link.
	{"github.com/tilism-labs/tilism-access/pkg/policydoc/policydoctest", "the test document builder is for _test.go files only"},
	// A production file that imported it would seal recovery key files at 16 rounds, not 100.
	{"github.com/tilism-labs/tilism-access/internal/client/recoverykey/recoverykeytest", "the cheap seal is for _test.go files only"},
	// Its key is public, and its CheapOpen would keep every opened key file's private key in memory.
	{"github.com/tilism-labs/tilism-access/internal/signer/signertest", "the reference helper is for _test.go files only"},
}

func TestTestOnlyPackagesAreImportedOnlyByTests(t *testing.T) {
	imports := goImports(t, openTree(t))
	for _, pkg := range testOnlyPackages {
		inTests := false
		for rel, paths := range imports {
			if !slices.Contains(paths, pkg.path) {
				continue
			}
			if strings.HasSuffix(rel, "_test.go") {
				inTests = true
			} else {
				t.Errorf("%s imports %s; %s", rel, pkg.path, pkg.why)
			}
		}
		if !inTests {
			t.Errorf("no test file imports %s, so this check has gone stale", pkg.path)
		}
	}
}

func repoFiles(t *testing.T) []string {
	t.Helper()
	return strings.Split(strings.TrimRight(string(git(t, "ls-files", "-z", "--cached", "--others", "--exclude-standard")), "\x00"), "\x00")
}

func goImports(t *testing.T, tree *os.Root) map[string][]string {
	t.Helper()
	imports := map[string][]string{}
	for _, rel := range repoFiles(t) {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		b, err := tree.ReadFile(rel)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), rel, b, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			continue
		}
		imports[rel] = nil
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			imports[rel] = append(imports[rel], p)
		}
	}
	return imports
}

var moduleRe = regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`)

var requireRe = regexp.MustCompile(`(?m)^\s*(?:require\s+)?([a-z0-9][^\s]*\.[^\s]+/[^\s]+)\s+v\S+`)
