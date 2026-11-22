package nonettest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var socketCalls = []string{"Socket*", "Connect", "Bind", "Listen", "NetlinkRIB"}

// watched maps an import path to the identifiers of that package that the source guard refuses, and a trailing "*" matches
// every name that starts with the rest. Packages are matched by import path and never by the name a file gives them, so an
// alias cannot dodge the list.
var watched = map[string][]string{
	"net": {"Dial*", "Listen*", "FileConn", "FileListener", "FilePacketConn", "Lookup*", "Resolve*", "DefaultResolver",
		"Interface*"},
	"syscall":                 socketCalls,
	"golang.org/x/sys/unix":   socketCalls,
	"golang.org/x/crypto/ssh": {"Dial"},
	// OpenTPM dials a Unix socket when its path is one, as NewEmulatorReadWriteCloser always does. internal/tpmkey
	// opens the device through linuxtpm.Open, which refuses anything but a device.
	"github.com/google/go-tpm/tpmutil":        {"OpenTPM", "NewEmulatorReadWriteCloser"},
	"github.com/google/go-tpm/tpm2/transport": {"OpenTPM"},
	"github.com/google/go-tpm/legacy/tpm2":    {"OpenTPM"},
}

// Exemption lets 1 function of 1 file of this module use the identifiers in Uses, and nothing else of the watched list.
type Exemption struct {
	File string
	Func string
	Uses []string
}

// NoNetworkCallsOutside fails t for each of the 3 platforms of the host if the non-test files of this module's packages
// that the package links use a watched identifier, except as an exemption allows. It is a tripwire for a mistake and not
// a sandbox: it judges names, and a method on a value is invisible to it.
func NoNetworkCallsOutside(t *testing.T, exemptions ...Exemption) {
	t.Helper()
	eachTarget(t, func(t *testing.T, pkgs []listed) {
		files, err := moduleSources(pkgs)
		if err != nil {
			t.Fatalf("read sources: %v", err)
		}
		for _, f := range sourceFindings(files, exemptions) {
			t.Error(f)
		}
	})
}

func moduleSources(pkgs []listed) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, p := range pkgs {
		if !p.inModule() {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, p.Module.Path), "/")
		for _, name := range p.GoFiles {
			src, err := os.ReadFile(filepath.Join(p.Dir, name)) //nolint:gosec // Dir and the names come from go list of this tree
			if err != nil {
				return nil, err
			}
			files[path.Join(rel, name)] = src
		}
	}
	return files, nil
}

func sourceFindings(files map[string][]byte, exemptions []Exemption) []string {
	type exempted struct{ file, fn, ident string }
	var out []string
	used := map[exempted]bool{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		uses, err := watchedUses(name, files[name])
		if err != nil {
			out = append(out, fmt.Sprintf("%s does not parse: %v", name, err))
			continue
		}
		for _, u := range uses {
			if slices.ContainsFunc(exemptions, func(e Exemption) bool {
				return e.File == name && e.Func == u.fn && slices.Contains(e.Uses, u.ident)
			}) {
				used[exempted{name, u.fn, u.ident}] = true
				continue
			}
			out = append(out, fmt.Sprintf("%s:%d: %s in %s", name, u.line, u.ident, where(u.fn)))
		}
	}
	for _, e := range exemptions {
		if _, ok := files[e.File]; !ok {
			out = append(out, fmt.Sprintf("%s is exempt and the scan did not read it", e.File))
			continue
		}
		for _, ident := range e.Uses {
			if !used[exempted{e.File, e.Func, ident}] {
				out = append(out, fmt.Sprintf("stale exemption: %s in %s no longer uses %s", e.File, where(e.Func), ident))
			}
		}
	}
	return out
}

func where(fn string) string {
	if fn == "" {
		return "package level"
	}
	return fn
}

type use struct {
	line  int
	fn    string
	ident string
}

// watchedUses returns each use of a watched identifier and each dot import of a watched package. A local variable named
// like an import counts as the import, which can only add a finding.
func watchedUses(name string, src []byte) ([]use, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var uses []use
	local := map[string]string{}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		if _, ok := watched[p]; !ok {
			continue
		}
		switch {
		case imp.Name == nil:
			local[path.Base(p)] = p
		case imp.Name.Name == ".":
			uses = append(uses, use{line: fset.Position(imp.Pos()).Line, ident: p + ".* (dot import)"})
		case imp.Name.Name != "_":
			local[imp.Name.Name] = p
		}
	}
	for _, decl := range file.Decls {
		var fn string
		if f, ok := decl.(*ast.FuncDecl); ok {
			fn = f.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && refused(local[id.Name], sel.Sel.Name) {
				uses = append(uses, use{line: fset.Position(sel.Pos()).Line, fn: fn, ident: local[id.Name] + "." + sel.Sel.Name})
			}
			return true
		})
	}
	return uses, nil
}

func refused(importPath, name string) bool {
	return slices.ContainsFunc(watched[importPath], func(pattern string) bool {
		if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
			return strings.HasPrefix(name, prefix)
		}
		return name == pattern
	})
}
