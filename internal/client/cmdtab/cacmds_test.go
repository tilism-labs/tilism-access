package cmdtab

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestCAHostRefusesAWrongCommandLineBeforeTouchingAnyState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no name", []string{"ca", "host"}, "ca host takes 1 server name"},
		{"2 names", []string{"ca", "host", "a", "b"}, "ca host takes 1 server name"},
		{"a name that is no host name", []string{"ca", "host", "Web 1"}, "is not a host name"},
		{"a flag that ca host does not have", []string{"ca", "host", "web1", "--yes"}, "unknown flag"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader("y\n"), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}

func TestCAUninstallRefusesAWrongCommandLineBeforeTouchingAnyState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no name", []string{"ca", "uninstall"}, "ca uninstall takes 1 server name"},
		{"2 names", []string{"ca", "uninstall", "a", "b"}, "ca uninstall takes 1 server name"},
		{"a name that is no host name", []string{"ca", "uninstall", "Web 1", "--yes"}, "is not a host name"},
		{"a flag that ca uninstall does not have", []string{"ca", "uninstall", "web1", "--no-tpm"}, "unknown flag"},
		{"no terminal and no --yes", []string{"ca", "uninstall", "web1"}, "or add --yes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader("y\n"), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}

func TestCAHostSaysWhyTheServerRefusedAndExits1(t *testing.T) {
	tests := []struct {
		name   string
		status uint32
		stderr string
		want   string
	}{
		{"no TPM", 3, "", "--no-tpm"},
		{"not Linux with systemd", 4, "", "upgrade web1"},
		{"a user that is taken", 5, "", "Rename or remove that account on web1"},
		{"a lost key", 6, "", "tilism ca uninstall web1 and then tilism ca host web1"},
		{"no tlmaccess-ca on the server", 127, "", "upgrade web1"},
		{"a sudo that needs a password", 1, "sudo: a password is required\n", "a password is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := enroltest.NewServer(t, false)
			owner := enroltest.NewOwner(t, host, "web1.test")
			host.ScriptContaining("tlmaccess-ca --install", enroltest.Reply{Status: tc.status, Stderr: tc.stderr})
			session, err := enrol.OpenSession(enrol.ProbeConfig{Environ: os.Environ(), Config: owner.Config, Scratch: t.TempDir()}, "owner@web1.test", host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			_, installErr := enrol.InstallCA(t.Context(), session, "web1", enrol.CASpec{Anchor: policydoc.Anchor{}})
			table := Table{{Name: "refused", Sets: Owner, Handler: func(context.Context, *Call) error { return hostAddExit(installErr) }}}
			var out, errOut bytes.Buffer
			code := Dispatch(t.Context(), table, Env{Stdout: &out, Stderr: &errOut}, []string{"refused"})
			if code != ExitFailed || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d with stderr %q, want exit %d and stderr that says %q", code, errOut.String(), ExitFailed, tc.want)
			}
		})
	}
}

// platformReads names what a CA verb reads of the machine it runs on: runtime.GOOS and runtime.GOARCH, an import of
// os/exec, and a string that holds sudo, which only root.go of the enrol package may, as the 1 owner of what runs as root.
func platformReads(fset *token.FileSet, f *ast.File) []string {
	var found []string
	at := func(n ast.Node, what string) { found = append(found, fset.Position(n.Pos()).String()+": "+what) }
	for _, imp := range f.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err == nil && path == "os/exec" {
			at(imp, "imports os/exec")
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && x.Name == "runtime" && (n.Sel.Name == "GOOS" || n.Sel.Name == "GOARCH") {
				at(n, "reads runtime."+n.Sel.Name)
			}
		case *ast.BasicLit:
			if n.Kind == token.STRING && strings.Contains(n.Value, "sudo") {
				at(n, "has a string that holds sudo")
			}
		}
		return true
	})
	return found
}

func TestTheCAVerbsReadNothingOfThisMachinesPlatform(t *testing.T) {
	fset := token.NewFileSet()
	files := 0
	for _, path := range []string{"cacmds.go", "../publish/cahost.go", "../enrol/ca.go"} {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, read := range platformReads(fset, f) {
			t.Error(read)
		}
	}
	if files != 3 {
		t.Fatalf("%d files were read, want 3", files)
	}
}
