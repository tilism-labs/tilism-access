package enrol

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// caInstallMarker is in the command that installs the CA and in no other, --installed's included, so it holds the quote that
// closes the command.
const caInstallMarker = "tlmaccess-ca --install" + rootEnd

func caSpecFor(adminKey string) CASpec {
	return CASpec{CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: coordinatorPin, Tenant: "123e4567-e89b-42d3-a456-426614174000",
		Custody: CustodyTPM, Anchor: policydoc.Anchor{Keys: []string{adminKey}, Threshold: 1}}
}

func installOn(t *testing.T, r rig, spec CASpec, reply enroltest.Reply) (CAKeys, error) {
	t.Helper()
	r.host.ScriptContaining(caInstallMarker, reply)
	s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	return InstallCA(t.Context(), s, "web1", spec)
}

func TestInstallCATakesOnlyTheAnswerItKnows(t *testing.T) {
	line := func(s ssh.Signer) string { return enroltest.Line(s.PublicKey()) }
	ca, relay, fileCA, p256Relay := line(enroltest.NewECDSASigner(t)), line(enroltest.NewSigner(t)), line(enroltest.NewSigner(t)), line(enroltest.NewECDSASigner(t))
	tests := []struct {
		name            string
		answer          string
		custody, wantCA string
		wantErr         error
	}{
		{name: "the 2 keys, as cmd/tlmaccess-ca prints them", answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`+"\n", ca, relay)},
		{name: "the 2 keys of a file custody", custody: CustodyFile, wantCA: fileCA, answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`+"\n", fileCA, relay)},
		{name: "a CA key of the TPM's type, under a file custody", custody: CustodyFile, answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`+"\n", ca, relay), wantErr: ErrCAAnswer},
		{name: "a relay key that is not ed25519", answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`+"\n", ca, p256Relay), wantErr: ErrCAAnswer},
		{name: "no answer", answer: "", wantErr: ErrCAAnswer},
		{name: "an answer with no line end", answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`, ca, relay), wantErr: ErrCAAnswer},
		{name: "no relay key", answer: fmt.Sprintf(`{"ca":%q}`+"\n", ca), wantErr: ErrCAAnswer},
		{name: "a field that the answer does not have", answer: fmt.Sprintf(`{"ca":%q,"relay":%q,"extra":1}`+"\n", ca, relay), wantErr: ErrCAAnswer},
		{name: "a second object after the first", answer: fmt.Sprintf(`{"ca":%q,"relay":%q}`+"\n"+`{"ca":%q,"relay":%q}`+"\n", ca, relay, ca, relay), wantErr: ErrCAAnswer},
		{name: "a line that is no key", answer: fmt.Sprintf(`{"ca":%q,"relay":"not a key"}`+"\n", ca), wantErr: ErrCAAnswer},
		{name: "more than the cap", answer: strings.Repeat("a", maxCAAnswer+1), wantErr: ownerssh.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			spec := caSpecFor(ca)
			spec.Custody = cmp.Or(tt.custody, CustodyTPM)
			got, err := installOn(t, r, spec, enroltest.Reply{Text: tt.answer})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("InstallCA = %v, want %v", err, tt.wantErr)
			}
			if err != nil {
				if got.CA != nil || got.Relay != nil {
					t.Errorf("InstallCA refused and still returned %+v", got)
				}
				return
			}
			if wantCA := cmp.Or(tt.wantCA, ca); enroltest.Line(got.CA) != wantCA || enroltest.Line(got.Relay) != relay {
				t.Errorf("InstallCA returned %s and %s, want the answer's 2 keys", enroltest.Line(got.CA), enroltest.Line(got.Relay))
			}
			conns := r.host.Seen()
			if last := conns[len(conns)-1]; last.Command != caInstallCommand {
				t.Errorf("the host was asked %q, want %q", last.Command, caInstallCommand)
			}
			var sent map[string]json.RawMessage
			if err := json.Unmarshal(conns[len(conns)-1].Stdin, &sent); err != nil || len(sent) != 5 {
				t.Errorf("the host read %q, want 1 JSON object of the 5 fields of the spec: %v", conns[len(conns)-1].Stdin, err)
			}
		})
	}
}

func TestInstallCATellsApartWhyTheServerRefused(t *testing.T) {
	tests := []struct {
		name    string
		status  uint32
		wantErr error
		advice  string
	}{
		{"no TPM", 3, ErrCANoTPM, "tilism ca host web1 --no-tpm to keep the CA's key in a 0600 file that only the CA's own user reads, which is not encrypted"},
		{"not Linux with systemd", 4, ErrCAPlatform, "upgrade web1"},
		{"no tlmaccess-ca on the server", 127, ErrCAPlatform, "upgrade web1"},
		{"an account that is not the CA's", 5, ErrCAUserTaken, "Rename or remove that account on web1"},
		{"a key that is gone", 6, ErrCAKeyLost, "tilism ca uninstall web1 and then tilism ca host web1"},
		{"a failed install", 1, nil, ""},
		{"the ssh that could not connect", 255, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, false)
			ca := enroltest.Line(enroltest.NewSigner(t).PublicKey())
			got, err := installOn(t, r, caSpecFor(ca), enroltest.Reply{Status: tt.status, Stderr: "the server says so\n"})
			switch {
			case err == nil:
				t.Fatal("InstallCA succeeded")
			case tt.wantErr != nil && !errors.Is(err, tt.wantErr), errors.Is(err, ErrCARefused) != (tt.wantErr != nil):
				t.Fatalf("InstallCA = %v, want %v, and a refusal of the server only for a status that it tells apart", err, tt.wantErr)
			case !strings.Contains(err.Error(), tt.advice), !strings.Contains(err.Error(), `"the server says so"`):
				t.Fatalf("InstallCA = %v, want the advice %q and the server's own line", err, tt.advice)
			}
			if got.CA != nil || got.Relay != nil {
				t.Errorf("InstallCA failed and still returned %+v", got)
			}
		})
	}
}

func TestInstallCARefusesASpecOverWhatTheHostReads(t *testing.T) {
	r := newRig(t, false)
	spec := caSpecFor("k")
	spec.Anchor.Keys = make([]string, 70000)
	if _, err := installOn(t, r, spec, enroltest.Reply{}); !errors.Is(err, ErrCASpec) || len(r.host.Seen()) != 0 {
		t.Errorf("InstallCA = %v after %d connections, want %v and none", err, len(r.host.Seen()), ErrCASpec)
	}
}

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
			want: []string{"the server refused to remove the CA: it is not Linux with systemd and tlmaccess-ca. " + platform, "run tilism ca host on another server now"}, not: []string{"refused to install", "upgrade"}},
		{name: "no tlmaccess-ca on the server", reply: enroltest.Reply{Status: 127}, wantErr: ErrCAPlatform, refused: true,
			want: []string{"the server refused to remove the CA: it is not Linux with systemd and tlmaccess-ca. " + platform}, not: []string{"refused to install", "upgrade"}},
		{name: "an account that is not the CA's", reply: enroltest.Reply{Status: 5}, wantErr: ErrCAUserTaken, refused: true,
			want: []string{"the server refused to remove the CA: it has an account called tlmaccess-ca that is not a service account. Nothing was removed on web1, because tilism never deletes an account that it did not make. Rename or remove that account on web1, and run tilism ca uninstall web1 again"}, not: []string{"refused to install", "repairs"}},
		{name: "a status that only an install exits with", reply: enroltest.Reply{Status: 3, Stderr: "the server says so\n"}, want: []string{"did not finish", `"the server says so"`}},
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
			ctx := t.Context()
			if tt.hang {
				release := make(chan struct{})
				t.Cleanup(func() { close(release) })
				r.host.OnCommand(func(string) { <-release })
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}
			s, err := OpenSession(r.probeConfig(), testTarget, r.host.HostKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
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
	}{{"exitNoTPM", ErrCANoTPM}, {"exitPlatform", ErrCAPlatform}, {"exitUserTaken", ErrCAUserTaken}, {"exitKeyLost", ErrCAKeyLost}} {
		code, found := codes[c.name]
		if !found {
			drift = append(drift, c.name+" is not a constant of main.go")
		} else if _, got := caRefusal(caInstall, code, "web1"); !errors.Is(got, c.want) {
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
		{name: "a code that is no integer", pattern: `(exitNoTPM\s*=\s*)3`, repl: "${1}1 + 2", want: "neither an integer"},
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
