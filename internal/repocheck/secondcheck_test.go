package repocheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
)

// fence is a name of the package at pkg that only the listed sites may use, in the files under the directory under ("" for
// the whole repository), each with why it may.
type fence struct {
	pkg, under string
	sites      map[string]string
}

type fenceTable map[string]fence

// fences are the names that let code check a signature without ssh-keygen. Only the iPhone app may do that, so only the
// code that cmd/tilism's TilismCall reaches may use them.
var fences = fenceTable{
	"sshsig.NewVerifierWithSecondCheck": {pkg: "github.com/tilism-labs/tilism-access/pkg/sshsig", sites: map[string]string{
		"internal/client/publish/later.go Publisher.verifier": "only under signer.InProcess, whose context only entry.call makes, as signer.WithCallbacks's fence holds",
		"cmd/tilism/internal/helper/follow.go call.walk":      "the helper's follow, whose 1 caller is TilismHelper, the app's export, with the check that TilismSetVerifier registered",
	}},
	"signer.WithCallbacks": {pkg: "github.com/tilism-labs/tilism-access/internal/signer", sites: map[string]string{
		"cmd/tilism/call.go entry.call": "the entry of TilismCall, which is the 1 call into the app",
	}},
}

func (t fenceTable) covers(rel, p string) bool {
	for _, fc := range t {
		if fc.pkg == p && strings.HasPrefix(rel, fc.under) {
			return true
		}
	}
	return false
}

func fencedUsesOf(t fenceTable, rel string, src []byte) ([]processUse, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil, err
	}
	names, found := importNames(fset, rel, f, func(p string) bool { return t.covers(rel, p) })
	eachNode(f, func(fn string, n ast.Node) {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return
		}
		p, name := qualified(sel, names)
		use := path.Base(p) + "." + name
		if fc, ok := t[use]; ok && fc.pkg == p && strings.HasPrefix(rel, fc.under) {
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
			uses, err := fencedUsesOf(fences, "x.go", []byte(r.src))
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
	checkFences(t, fences, func(u processUse, site string) string {
		return fmt.Sprintf("%s: spec/sshsig.md, \"The second check\", lets only the iPhone app check a signature without ssh-keygen, so only the code that cmd/tilism's TilismCall reaches uses %s. Check with sshsig.NewOpenSSHVerifier, or add %q to the fence's sites with the reason that only a call reaches it", u, u.Name, site)
	})
}

func checkFences(t *testing.T, table fenceTable, refuse func(u processUse, site string) string) {
	t.Helper()
	tree := openTree(t)
	unused := map[string]bool{}
	for use, fc := range table {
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
		uses, err := fencedUsesOf(table, rel, src)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, u := range uses {
			site := strings.TrimSuffix(u.key(), " "+u.Name)
			if _, ok := table[u.Name].sites[site]; ok {
				delete(unused, u.key())
				continue
			}
			t.Error(refuse(u, site))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(unused)) {
		t.Errorf("a fence allows %q, which no longer uses its name, so remove it", key)
	}
}
