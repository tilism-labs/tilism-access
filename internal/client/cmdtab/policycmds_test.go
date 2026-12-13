package cmdtab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/keys"
)

func TestCheckOfflineJudgesTheFileOfTheOwnerStateOrOfItsFlag(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	readPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	readSSH, err := ssh.NewPublicKey(&readPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	readKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(readSSH)))
	owner := filepath.Join(dir, "tlmaccess", "owner")
	if err := keys.Save(owner, keys.State{ReadKey: readKey, Keys: []keys.Key{{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}}}); err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("../policy/testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	elsewhere := filepath.Join(t.TempDir(), "other.yaml")
	write(elsewhere, "hosts: {}\nadmin_keys: []\n")
	tests := []struct {
		name     string
		stateYML string
		args     []string
		code     int
		stdout   string
		stderr   string
	}{
		{"a clean file in the owner state", "hosts:\n  web1: {}\n", []string{"check", "--offline"}, ExitDone, "policy.yaml has no errors", ""},
		{"the example of policy-file.md", string(example), []string{"check", "--offline"}, ExitDone, "also checks it against your published policy", ""},
		{"a key of the file that is the device's read key", "hosts: {}\nagents:\n  a: {key: " + readKey + "}\n", []string{"check", "--offline"}, ExitFailed, "(Key)", ""},
		{"a finding in the owner state's file", "hosts: {}\nadmin_keys: []\n", []string{"check", "--offline"}, ExitFailed,
			`policy.yaml:2: unknown field "admin_keys" in the top level of the file (admin keys come from "tlmaccess key add")`, ""},
		{"a warning of the grants compile", "hosts:\n  web1: {}\n  db1: {root_account: rescue}\ngrants:\n  - {who: owner, as: root, on: \"*\"}\n", []string{"check", "--offline"}, ExitLook,
			`policy.yaml:5: warning: host "db1" has the root account "rescue"`, ""},
		{"a warning beside a refusal", "hosts:\n  db1: {root_account: rescue}\ngrants:\n  - {who: owner, as: root, on: db1}\n", []string{"check", "--offline"}, ExitFailed,
			`policy.yaml:4: warning: host "db1" has the root account "rescue"`, ""},
		{"a refusal of the grants compile", "hosts:\n  db1: {root_account: rescue}\nagents:\n  a: {key: " + publicKeyLine(t) + "}\ngrants:\n  - {who: a, as: root, on: db1, envelope: true, ttl: 15m, commands: [/usr/bin/id]}\n", []string{"check", "--offline"}, ExitFailed,
			`policy.yaml:6: host "db1" has the root account "rescue", where root can't log in, so the envelope grant would open nothing there (Invalid)`, ""},
		{"the file of the flag instead of the owner state's", "hosts: {}\n", []string{"check", "--offline", "--file", elsewhere}, ExitFailed, `policy.yaml:2: unknown field "admin_keys"`, ""},
		{"a file that is not there", "hosts: {}\n", []string{"check", "--offline", "--file", filepath.Join(dir, "missing.yaml")}, ExitFailed, "", "no such file"},
		{"a positional argument", "hosts: {}\n", []string{"check", "--offline", "web1"}, ExitUsage, "", "check takes no arguments"},
		{"a run that asks for the preflight tier", "hosts: {}\n", []string{"check"}, ExitFailed, "", "the preflight tier is not built yet"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			write(filepath.Join(owner, "policy.yaml"), tt.stateYML)
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tt.args); code != tt.code {
				t.Errorf("exit %d, want %d, stderr %q", code, tt.code, errOut.String())
			}
			if !strings.Contains(out.String(), tt.stdout) || !strings.Contains(errOut.String(), tt.stderr) {
				t.Errorf("stdout %q and stderr %q, want them to contain %q and %q", out.String(), errOut.String(), tt.stdout, tt.stderr)
			}
		})
	}
}

func TestCheckDismissHidesAShellEscapeUntilItsCommandChanges(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	owner := filepath.Join(dir, "tlmaccess", "owner")
	if err := keys.Save(owner, keys.State{Keys: []keys.Key{{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}}}); err != nil {
		t.Fatal(err)
	}
	const warning = `the sudo command "/usr/bin/vim" as root in role "r" on host "web1" can open a shell and write any file (editor)`
	agent := publicKeyLine(t)
	file := func(hosts, command string) string {
		return "hosts:\n" + hosts + "agents:\n  a: {key: " + agent + "}\nroles:\n  r: {account: deploy, sudo: [\"" + command + "\"]}\ngrants:\n  - {who: a, as: r, on: \"*\"}\n"
	}
	const web1, web1web2 = "  web1: {}\n", "  web1: {}\n  web2: {}\n"
	steps := []struct {
		name    string
		rewrite string
		args    []string
		code    int
		stdout  string
		absent  string
	}{
		{"the warning shows", file(web1, "/usr/bin/vim"), []string{"check", "--offline"}, ExitLook, warning, ""},
		{"the dismissal is stored", "", []string{"check", "--dismiss", "r", "/usr/bin/vim"}, ExitDone, "Hidden: the sudo command", ""},
		{"the warning is hidden and counted", "", []string{"check", "--offline"}, ExitDone, "1 dismissed shell-escape warnings are hidden", warning},
		{"a server that gets the role later shows alone", file(web1web2, "/usr/bin/vim"), []string{"check", "--offline"}, ExitLook, `on host "web2" can open`, `"web1"`},
		{"a changed command shows again", file(web1, "/usr/bin/vim -R"), []string{"check", "--offline"}, ExitLook, `"/usr/bin/vim -R" as root`, "dismissed"},
	}
	for _, s := range steps {
		if s.rewrite != "" {
			if err := os.WriteFile(filepath.Join(owner, "policy.yaml"), []byte(s.rewrite), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out, errOut bytes.Buffer
		env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
		code := Dispatch(t.Context(), Commands(), env, s.args)
		if code != s.code || !strings.Contains(out.String(), s.stdout) || (s.absent != "" && strings.Contains(out.String(), s.absent)) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want exit %d, stdout with %q and without %q", s.name, code, out.String(), errOut.String(), s.code, s.stdout, s.absent)
		}
	}
}
