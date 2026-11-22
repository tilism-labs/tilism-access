package repocheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
)

// fence is a name of the package at pkg that only the code of a call into the app may use, with each function that may
// and why.
type fence struct {
	pkg   string
	sites map[string]string
}

// fences are the names that let code check a signature without ssh-keygen. Only the iPhone app may do that, so only the
// code that cmd/tilism's TilismCall reaches may use them.
var fences = map[string]fence{
	"sshsig.NewVerifierWithSecondCheck": {pkg: "github.com/tilism-labs/tilism-access/pkg/sshsig", sites: map[string]string{
		"internal/client/publish/later.go Publisher.verifier": "only under signer.InProcess, whose context only entry.call makes, as signer.WithCallbacks's fence holds",
	}},
	"signer.WithCallbacks": {pkg: "github.com/tilism-labs/tilism-access/internal/signer", sites: map[string]string{
		"cmd/tilism/call.go entry.call": "the entry of TilismCall, which is the 1 call into the app",
	}},
}

func fencedPackage(p string) bool {
	for _, fc := range fences {
		if fc.pkg == p {
			return true
		}
	}
	return false
}

func fencedUsesOf(rel string, src []byte) ([]processUse, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil, err
	}
	names, found := importNames(fset, rel, f, fencedPackage)
	eachNode(f, func(fn string, n ast.Node) {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return
		}
		p, name := qualified(sel, names)
		use := path.Base(p) + "." + name
		if fc, ok := fences[use]; ok && fc.pkg == p {
			found = append(found, processUse{Rel: rel, Line: fset.Position(n.Pos()).Line, Func: fn, Name: use})
		}
	})
	return found, nil
}

func TestTheSecondCheckRuleCatchesWhatItNames(t *testing.T) {
	rows := []struct {
		name string
		src  string
		want []string
	}{
		{"a call", `package p; import "github.com/tilism-labs/tilism-access/pkg/sshsig"; func f() { _, _ = sshsig.NewVerifierWithSecondCheck(nil, nil) }`, []string{"x.go:1: sshsig.NewVerifierWithSecondCheck in f"}},
		{"a value under another name", `package p; import s "github.com/tilism-labs/tilism-access/pkg/sshsig"; var f = s.NewVerifierWithSecondCheck`, []string{"x.go:1: sshsig.NewVerifierWithSecondCheck in package scope"}},
		{"a dot import", `package p; import . "github.com/tilism-labs/tilism-access/pkg/sshsig"; var _ = Verify`, []string{"x.go:1: dot import of github.com/tilism-labs/tilism-access/pkg/sshsig in package scope"}},
		{"the in-process context", `package p; import "github.com/tilism-labs/tilism-access/internal/signer"; func f() { _ = signer.WithCallbacks(nil, nil, nil) }`, []string{"x.go:1: signer.WithCallbacks in f"}},
		{"the ssh-keygen verifier", `package p; import "github.com/tilism-labs/tilism-access/pkg/sshsig"; var f = sshsig.NewOpenSSHVerifier`, nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			uses, err := fencedUsesOf("x.go", []byte(r.src))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, u := range uses {
				got = append(got, u.String())
			}
			if !slices.Equal(got, r.want) {
				t.Errorf("got %q, want %q", got, r.want)
			}
		})
	}
}

func TestOnlyTheArchiveExportsPathChecksASignatureWithoutSSHKeygen(t *testing.T) {
	tree := openTree(t)
	unused := map[string]bool{}
	for use, fc := range fences {
		for site := range fc.sites {
			unused[site+" "+use] = true
		}
	}
	for _, rel := range repoFiles(t) {
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			continue
		}
		src, err := tree.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		uses, err := fencedUsesOf(rel, src)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, u := range uses {
			site := strings.TrimSuffix(u.key(), " "+u.Name)
			if _, ok := fences[u.Name].sites[site]; ok {
				delete(unused, u.key())
				continue
			}
			t.Errorf("%s: spec/sshsig.md, \"The second check\", lets only the iPhone app check a signature without ssh-keygen, so only the code that cmd/tilism's TilismCall reaches uses %s. Check with sshsig.NewOpenSSHVerifier, or add %q to the fence's sites with the reason that only a call reaches it", u, u.Name, site)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(unused)) {
		t.Errorf("a fence allows %q, which no longer uses its name, so remove it", key)
	}
}
