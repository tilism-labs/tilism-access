package gate

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	testNamespace = "test-ns"

	sshPath    = "golang.org/x/crypto/ssh"
	sshsigPath = "github.com/tilism-labs/tilism-access/pkg/sshsig"
	signerPath = "github.com/tilism-labs/tilism-access/internal/signer"
)

type exemptKey struct{ file, decl string }

// signerExempt lists the only exported functions outside the gate that may return a signer, each with its reason.
// [staleExemptions] fails an entry that no longer matches a leak.
var signerExempt = map[exemptKey]string{
	{"../readagent/start.go", "Dial"}: "the holder is the boundary, not the Go type: Dial takes its socket from SocketPath and refuses a " +
		"link, a non-socket and any holder whose 1 key is not the one it is given, so its signer asks only the read key's holder " +
		"(TestDialDialsOnlyTheHolderOfTheKeyItIsGiven), and that holder, which keys.ServeReadKey runs with namespaceSigner, signs " +
		"only in the read namespaces whatever its caller asks",
}

// TestNothingOutsideTheGateReachesARawSigner fails on any exported API outside the gate that returns an ssh.Signer, and on
// a use of any signer loader outside this package, since either lets new code sign unregistered bytes. readagent.Dial is
// exempt because its signer signs only in the read namespaces.
func TestNothingOutsideTheGateReachesARawSigner(t *testing.T) {
	fset := token.NewFileSet()
	var leaks []string
	used := map[exemptKey]bool{}
	files := 0
	loaders := signerLoaders(t, fset)
	for _, root := range []string{"..", filepath.Join("..", "..", "..", "cmd")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			files++
			calls := loaders
			if filepath.Dir(path) == filepath.Join("..", "gate") {
				calls = nil
			}
			leaks = append(leaks, scanFile(fset, filepath.ToSlash(path), f, calls, signerExempt, used)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 {
		t.Fatal("no source file was read, so nothing was checked")
	}
	for _, l := range slices.Concat(leaks, staleExemptions(signerExempt, used)) {
		t.Error(l)
	}
}

func TestTheScanFlagsEveryTypeThatCanSign(t *testing.T) {
	tests := []struct{ name, decl string }{
		{"ssh.Signer", "func Leak() ssh.Signer { return nil }"},
		{"ssh.AlgorithmSigner", "func Leak() ssh.AlgorithmSigner { return nil }"},
		{"ssh.MultiAlgorithmSigner", "type Leak struct{ S ssh.MultiAlgorithmSigner }"},
		{"sshsig.MessageSigner", "var Leak sshsig.MessageSigner"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "package p\nimport (\n\"golang.org/x/crypto/ssh\"\n\"github.com/tilism-labs/tilism-access/pkg/sshsig\"\n)\n" + tc.decl
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "leak.go", src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if leaks := rawSignerLeaks(fset, f, nil); len(leaks) != 1 {
				t.Errorf("the scan found %v in %q, want 1 leak", leaks, tc.decl)
			}
		})
	}
}

func TestAnExemptionCoversOnlyItsFunctionInItsFile(t *testing.T) {
	exempt := map[exemptKey]string{{"x/start.go", "Dial"}: "test"}
	tests := []struct {
		name, path, decl string
		wantLeaks        int
		wantStale        int
	}{
		{"the exempted function passes", "x/start.go", "func Dial() ssh.Signer { return nil }", 0, 0},
		{"another exported signer in the exempted file leaks", "x/start.go", "func Dial() ssh.Signer { return nil }\nfunc Other() ssh.Signer { return nil }", 1, 0},
		{"a method of the exempted name leaks", "x/start.go", "func Dial() ssh.Signer { return nil }\nfunc (T) Dial() ssh.Signer { return nil }\ntype T int", 1, 0},
		{"the same name in another file leaks", "x/other.go", "func Dial() ssh.Signer { return nil }", 1, 1},
		{"an entry whose function no longer leaks is stale", "x/start.go", "func Dial() int { return 0 }", 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.path, "package p\nimport \"golang.org/x/crypto/ssh\"\n"+tc.decl, 0)
			if err != nil {
				t.Fatal(err)
			}
			used := map[exemptKey]bool{}
			if got := scanFile(fset, tc.path, f, nil, exempt, used); len(got) != tc.wantLeaks {
				t.Errorf("leaks = %q, want %d", got, tc.wantLeaks)
			}
			if got := staleExemptions(exempt, used); len(got) != tc.wantStale {
				t.Errorf("stale = %q, want %d", got, tc.wantStale)
			}
		})
	}
}

func scanFile(fset *token.FileSet, path string, f *ast.File, loaders []string, exempt map[exemptKey]string, used map[exemptKey]bool) []string {
	var out []string
	for _, l := range rawSignerLeaks(fset, f, loaders) {
		k := exemptKey{path, l.decl}
		if _, ok := exempt[k]; ok && l.decl != "" {
			used[k] = true
			continue
		}
		out = append(out, l.text)
	}
	return out
}

func staleExemptions(exempt map[exemptKey]string, used map[exemptKey]bool) []string {
	var found []string
	for k := range exempt {
		if !used[k] {
			found = append(found, k.decl+" in "+k.file+" is exempt in signerExempt and no longer returns a signer")
		}
	}
	slices.Sort(found)
	return found
}

func importName(f *ast.File, path, dflt string) string {
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return dflt
	}
	return ""
}

func isSelector(n ast.Node, pkg, sel string) bool {
	s, ok := n.(*ast.SelectorExpr)
	if !ok || pkg == "" || s.Sel.Name != sel {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg
}

type leak struct{ decl, text string }

func rawSignerLeaks(fset *token.FileSet, f *ast.File, loaders []string) []leak {
	sshName, signerName := importName(f, sshPath, "ssh"), importName(f, signerPath, "signer")
	signerTypes := []struct{ pkg, name string }{
		{sshName, "Signer"}, {sshName, "AlgorithmSigner"}, {sshName, "MultiAlgorithmSigner"},
		{importName(f, sshsigPath, "sshsig"), "MessageSigner"},
	}
	var leaks []leak
	add := func(n ast.Node, decl, what string) {
		leaks = append(leaks, leak{decl, fset.Position(n.Pos()).String() + ": " + what})
	}
	var handsOut func(e ast.Node) bool
	handsOut = func(e ast.Node) (found bool) {
		ast.Inspect(e, func(n ast.Node) bool {
			if ft, ok := n.(*ast.FuncType); ok {
				if ft.Results != nil {
					for _, r := range ft.Results.List {
						found = found || handsOut(r.Type)
					}
				}
				return false
			}
			found = found || slices.ContainsFunc(signerTypes, func(s struct{ pkg, name string }) bool { return isSelector(n, s.pkg, s.name) })
			return true
		})
		return found
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.IsExported() && (d.Recv == nil || exportedReceiver(d.Recv.List[0].Type)) && handsOut(d.Type) {
				name := d.Name.Name
				if d.Recv != nil {
					name = ""
				}
				add(d, name, "exported "+d.Name.Name+" returns an ssh.Signer")
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				leaks = append(leaks, exportedSignerOfSpec(fset, spec, handsOut)...)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		for _, name := range loaders {
			if isSelector(n, signerName, name) {
				add(n, "", "signer."+name+" is used outside the gate")
			}
		}
		return true
	})
	return leaks
}

// signerLoaders finds the signer package's loaders by [rawSignerLeaks] rather than a list, so a new loader is held to the
// gate. It fails when the package hands out a signer some other way, or when it finds no loader.
func signerLoaders(t *testing.T, fset *token.FileSet) []string {
	t.Helper()
	dir := filepath.Join("..", "..", "signer")
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var loaders []string
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range rawSignerLeaks(fset, f, nil) {
			if l.decl == "" {
				t.Errorf("%s, and only the signer package's functions are held to the gate", l.text)
				continue
			}
			loaders = append(loaders, l.decl)
		}
	}
	if len(loaders) == 0 {
		t.Fatalf("no function of %s returns an ssh.Signer, so the scan reads none of its loaders", dir)
	}
	return loaders
}

func exportedReceiver(e ast.Expr) bool {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	id, ok := e.(*ast.Ident)
	return ok && id.IsExported()
}

func exportedSignerOfSpec(fset *token.FileSet, spec ast.Spec, handsOut func(ast.Node) bool) []leak {
	var leaks []leak
	flag := func(n ast.Node, name string) {
		leaks = append(leaks, leak{"", fset.Position(n.Pos()).String() + ": exported " + name + " hands out an ssh.Signer"})
	}
	switch s := spec.(type) {
	case *ast.ValueSpec:
		for _, name := range s.Names {
			if name.IsExported() && s.Type != nil && handsOut(s.Type) {
				flag(name, name.Name)
			}
		}
	case *ast.TypeSpec:
		if !s.Name.IsExported() {
			return nil
		}
		var fields *ast.FieldList
		switch t := s.Type.(type) {
		case *ast.StructType:
			fields = t.Fields
		case *ast.InterfaceType:
			fields = t.Methods
		default:
			if handsOut(s.Type) {
				flag(s, s.Name.Name)
			}
			return nil
		}
		for _, field := range fields.List {
			exported := len(field.Names) == 0
			for _, n := range field.Names {
				exported = exported || n.IsExported()
			}
			if exported && handsOut(field.Type) {
				flag(field, s.Name.Name+" field")
			}
		}
	}
	return leaks
}

func TestSignsOnlyRegisteredMessagesAndOnlyOnce(t *testing.T) {
	inner := testSigner(t)
	tests := []struct {
		name       string
		registered []string
		signs      []string
		want       []error
	}{
		{"a registered message is signed", []string{"a"}, []string{"a"}, []error{nil}},
		{"a message nobody registered is refused", nil, []string{"a"}, []error{ErrNotRegistered}},
		{"1 registration pays for 1 signature", []string{"a"}, []string{"a", "a"}, []error{nil, ErrNotRegistered}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := New(inner)
			for _, m := range tc.registered {
				if err := g.Register(testNamespace, []byte(m)); err != nil {
					t.Fatal(err)
				}
			}
			for i, m := range tc.signs {
				armored, err := sshsig.Sign(g, testNamespace, []byte(m))
				if !errors.Is(err, tc.want[i]) {
					t.Fatalf("signature %d: err = %v, want %v", i, err, tc.want[i])
				}
				if err != nil {
					continue
				}
				if _, err := sshsig.Verify([]ssh.PublicKey{inner.PublicKey()}, testNamespace, []byte(m), armored); err != nil {
					t.Errorf("signature %d does not verify: %v", i, err)
				}
			}
		})
	}
}
