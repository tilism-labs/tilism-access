package enrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
)

func TestUninstallCAIsNilOnlyForAnExitOfZero(t *testing.T) {
	const platform = "Nothing was removed on web1, because a CA runs only on a server that has Linux with systemd"
	tests := []struct {
		name    string
		reply   enroltest.Reply
		wantErr error
		refused bool
		want    []string
		not     []string
	}{
		{name: "exit 0", reply: enroltest.Reply{Text: "removed\n"}},
		{name: "not Linux with systemd", reply: enroltest.Reply{Status: 4}, wantErr: ErrCAPlatform, refused: true,
			want: []string{"the server refused to remove the CA: it is not Linux with systemd and tlmaccess-ca. " + platform, "run tilism ca host on another server now"}, not: []string{"upgrade"}},
		{name: "no tlmaccess-ca on the server", reply: enroltest.Reply{Status: 127}, wantErr: ErrCAPlatform, refused: true,
			want: []string{"the server refused to remove the CA: it is not Linux with systemd and tlmaccess-ca. " + platform}, not: []string{"upgrade"}},
		{name: "an account that is not the CA's", reply: enroltest.Reply{Status: 5}, wantErr: ErrCAUserTaken, refused: true,
			want: []string{"the server refused to remove the CA: it has an account called tlmaccess-ca that is not a service account. Nothing was removed on web1, because Tilism Access never deletes an account that it did not make. Rename or remove that account on web1, and run tilism ca uninstall web1 again"}, not: []string{"repairs"}},
		{name: "a status that the removal does not tell apart", reply: enroltest.Reply{Status: 3, Stderr: "the server says so\n"}, want: []string{"did not finish", `"the server says so"`}},
		{name: "a failed removal", reply: enroltest.Reply{Status: 1, Stderr: "the server says so\n"}, want: []string{`"the server says so"`}},
		{name: "more than the cap", reply: enroltest.Reply{Text: strings.Repeat("a", maxCAAnswer+1)}, wantErr: ownerssh.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			r.host.ScriptContaining("tlmaccess-ca --uninstall", tt.reply)
			s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			err = UninstallCA(t.Context(), s, "web1")
			failing := tt.wantErr != nil || len(tt.want) > 0
			switch {
			case !failing && err != nil:
				t.Fatalf("UninstallCA = %v, want nil for an exit of 0", err)
			case failing && err == nil:
				t.Fatal("UninstallCA succeeded")
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr), errors.Is(err, ErrCARefused) != tt.refused:
				t.Fatalf("UninstallCA = %v, want %v and a refusal of the server: %v", err, tt.wantErr, tt.refused)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("UninstallCA = %v, want text %q", err, w)
				}
			}
			for _, n := range tt.not {
				if strings.Contains(err.Error(), n) {
					t.Errorf("UninstallCA = %v, want no text %q", err, n)
				}
			}
			if seen := r.host.Seen(); len(seen) != 1 || seen[0].Command != caUninstallCommand || len(seen[0].Stdin) != 0 {
				t.Errorf("the host saw %+v, want the 1 command %q with no stdin", seen, caUninstallCommand)
			}
		})
	}
}

func TestCAInstalledIsFalseOnlyForAnExitOfThree(t *testing.T) {
	if caNotInstalled != cahost.ExitNotInstalled {
		t.Fatalf("caNotInstalled is %d, and tlmaccess-ca --installed exits %d for no CA", caNotInstalled, cahost.ExitNotInstalled)
	}
	tests := []struct {
		name      string
		reply     enroltest.Reply
		hang      bool
		installed bool
		want      string
	}{
		{name: "exit 0 is a CA", reply: enroltest.Reply{}, installed: true},
		{name: "exit 3 is no CA", reply: enroltest.Reply{Status: 3}},
		{name: "an error on the host", reply: enroltest.Reply{Status: 1, Stderr: "the server says so\n"}, want: `did not finish`},
		{name: "no tlmaccess-ca on the server", reply: enroltest.Reply{Status: 127}, want: "did not finish"},
		{name: "a run that the deadline ends", hang: true, want: "did not answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			r.host.Script(caInstalledCommand, tt.reply)
			s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			ctx := t.Context()
			if tt.hang {
				release := make(chan struct{})
				t.Cleanup(func() { close(release) })
				deadline := newDeadlineOnDemand(ctx)
				r.host.OnCommand(func(string) {
					deadline.startAfter(200 * time.Millisecond)
					<-release
				})
				ctx = deadline
			}
			installed, err := CAInstalled(ctx, s, "web1")
			switch {
			case tt.want == "" && (err != nil || installed != tt.installed):
				t.Fatalf("CAInstalled = %v, %v, want %v and no error", installed, err, tt.installed)
			case tt.want != "" && (err == nil || installed || !strings.Contains(err.Error(), tt.want) || errors.Is(err, ErrCARefused)):
				t.Fatalf("CAInstalled = %v, %v, want false and an error saying %q that is no refusal of the server", installed, err, tt.want)
			}
			if seen := r.host.Seen(); len(seen) != 1 || seen[0].Command != caInstalledCommand || len(seen[0].Stdin) != 0 {
				t.Errorf("the host saw %+v, want the 1 command %q with no stdin", seen, caInstalledCommand)
			}
		})
	}
}

// deadlineOnDemand is a context whose deadline starts when [deadlineOnDemand.startAfter] is called and then ends with
// context.DeadlineExceeded, so that [ownerssh.Run] takes its production deadline path. A context.WithCancel ends with
// context.Canceled, which that path does not take.
type deadlineOnDemand struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newDeadlineOnDemand(parent context.Context) *deadlineOnDemand {
	return &deadlineOnDemand{Context: context.WithoutCancel(parent), done: make(chan struct{})}
}

func (c *deadlineOnDemand) Done() <-chan struct{} { return c.done }

func (c *deadlineOnDemand) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (c *deadlineOnDemand) startAfter(d time.Duration) {
	c.once.Do(func() { time.AfterFunc(d, func() { close(c.done) }) })
}

const caMainPath = "../../../cmd/tlmaccess-ca/main.go"

// caExitCodes reads the constants of src whose names start with "exit". A value that is not an integer literal or
// cahost.ExitKeyLost is an error, so a constant that this reader can't read fails the test and is never skipped.
func caExitCodes(src []byte) (map[string]int, error) {
	f, err := parser.ParseFile(gotoken.NewFileSet(), "main.go", src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	codes := map[string]int{}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != gotoken.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			values := spec.(*ast.ValueSpec) //nolint:forcetypeassert // a const declaration holds only value specs
			for i, id := range values.Names {
				if !strings.HasPrefix(id.Name, "exit") {
					continue
				}
				if i >= len(values.Values) {
					return nil, fmt.Errorf("%s has no value of its own", id.Name)
				}
				if codes[id.Name], err = exitCodeOf(values.Values[i]); err != nil {
					return nil, fmt.Errorf("%s: %w", id.Name, err)
				}
			}
		}
	}
	return codes, nil
}

var cahostExits = map[string]int{"ExitKeyLost": cahost.ExitKeyLost, "ExitNoFirstHead": cahost.ExitNoFirstHead}

func exitCodeOf(e ast.Expr) (int, error) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == gotoken.INT {
			return strconv.Atoi(v.Value)
		}
	case *ast.SelectorExpr:
		if pkg, ok := v.X.(*ast.Ident); ok && pkg.Name == "cahost" {
			if code, found := cahostExits[v.Sel.Name]; found {
				return code, nil
			}
		}
	}
	return 0, errors.New("an exit code that is neither an integer nor 1 of cahost's named exits")
}

func caRefusalDrift(src []byte) []string {
	codes, err := caExitCodes(src)
	if err != nil {
		return []string{err.Error()}
	}
	var drift []string
	for _, c := range []struct {
		name string
		want error
	}{{"exitPlatform", ErrCAPlatform}, {"exitUserTaken", ErrCAUserTaken}} {
		code, found := codes[c.name]
		if !found {
			drift = append(drift, c.name+" is not a constant of main.go")
		} else if _, got := caRefusal(caUninstall, code, "web1"); !errors.Is(got, c.want) {
			drift = append(drift, fmt.Sprintf("%s is %d, which caRefusal gives %v, want %v", c.name, code, got, c.want))
		}
	}
	return drift
}

// TestCARefusalIsTheTableOfTheCAsExitCodes holds [caRefusal] to the constants of cmd/tlmaccess-ca/main.go, which `package
// main` keeps from every other package, so a code changed on 1 side can't give the advice of another refusal.
func TestCARefusalIsTheTableOfTheCAsExitCodes(t *testing.T) {
	src, err := os.ReadFile(caMainPath)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                string
		pattern, repl, want string
	}{
		{name: "main.go as it is"},
		{name: "a code that main.go changed", pattern: `(exitUserTaken\s*=\s*)5`, repl: "${1}9", want: "exitUserTaken is 9"},
		{name: "a constant that main.go lost", pattern: `\bexitPlatform\b`, repl: "exitPlatformGone", want: "exitPlatform is not a constant"},
		{name: "a code that is no integer", pattern: `(exitPlatform\s*=\s*)4`, repl: "${1}1 + 3", want: "neither an integer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			edited := src
			if tt.pattern != "" {
				if edited = regexp.MustCompile(tt.pattern).ReplaceAll(src, []byte(tt.repl)); bytes.Equal(edited, src) {
					t.Fatalf("the edit %q changed nothing in main.go", tt.pattern)
				}
			}
			drift := strings.Join(caRefusalDrift(edited), "\n")
			if (tt.want == "") != (drift == "") || !strings.Contains(drift, tt.want) {
				t.Errorf("the drift is %q, want %q", drift, tt.want)
			}
		})
	}
}
