package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

func paths(t *testing.T, text string) (p localstate.Paths, file string) {
	t.Helper()
	dir := t.TempDir()
	p = localstate.Paths{ModeLock: filepath.Join(dir, "mode.lock"), Owner: filepath.Join(dir, "owner")}
	file = filepath.Join(dir, FileName)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, file
}

func TestDismissKeepsTheIdentityOfEachCommandItHides(t *testing.T) {
	const file = "hosts:\n  web1: {}\n  web2: {}\nagents:\n  a: {key: <k10>}\nroles:\n  dba: {account: dba, sudo: [\"/usr/bin/psql\"], sudo_as: {postgres: [\"/usr/bin/psql\"]}}\n  ed: {account: ed, sudo: [\"/usr/bin/vim\"]}\n" +
		"grants:\n  - {who: a, as: dba, on: \"*\"}\n  - {who: a, as: ed, on: \"*\"}\n"
	p, path := paths(t, keyed(t, file))
	s := headSources(t)
	got, err := Dismiss(p, path, s, "dba", "/usr/bin/psql")
	want := []string{`the sudo command "/usr/bin/psql" as root in role "dba" on hosts "web1", "web2"`, `the sudo command "/usr/bin/psql" as "postgres" in role "dba" on hosts "web1", "web2"`}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Dismiss = %v, %v, want %v", got, err, want)
	}
	if _, err := Dismiss(p, path, s, "ed", "/usr/bin/vim"); err != nil {
		t.Fatal(err)
	}
	hidden, err := LoadDismissals(p.Owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"web1", "web2"} {
		for _, e := range []Escape{{host, "dba", "", "/usr/bin/psql"}, {host, "dba", "postgres", "/usr/bin/psql"}, {host, "ed", "", "/usr/bin/vim"}} {
			if !hidden[e] {
				t.Errorf("%v is not hidden, want it hidden", e)
			}
		}
	}
	if len(hidden) != 6 {
		t.Errorf("%d keys are hidden, want 6: %v", len(hidden), hidden)
	}
}

func TestDismissRefusesWhatItCannotNameAndWritesNothing(t *testing.T) {
	const file = "hosts:\n  web1: {}\nagents:\n  a: {key: <k10>}\nroles:\n  r: {account: deploy, sudo: [\"/usr/bin/vim\", \"/usr/bin/id\"]}\ngrants:\n  - {who: a, as: r, on: web1}\n"
	tests := []struct {
		name          string
		file          string
		role, command string
		want          string
	}{
		{"a command that opens no shell", file, "r", "/usr/bin/id", "no flagged command"},
		{"a file with a finding", "hosts: {}\nadmin_keys: []\n", "r", "/usr/bin/vim", "has errors"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, path := paths(t, keyed(t, tt.file))
			if _, err := Dismiss(p, path, headSources(t), tt.role, tt.command); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Dismiss error = %v, want one containing %q", err, tt.want)
			}
			if _, err := os.Stat(filepath.Join(p.Owner, DismissalsFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the refusal left %s: %v", DismissalsFile, err)
			}
		})
	}
}

func TestLoadDismissalsRefusesAFileItCannotReadWhole(t *testing.T) {
	entry := `{"role": "r", "command": "/usr/bin/vim"}`
	tests := []struct {
		name string
		file string
		want string
	}{
		{"no file", "", ""},
		{"a file of its version", `{"version": 1, "shell_escapes": [` + entry + `]}`, ""},
		{"a field it does not know", `{"version": 1, "shell_escapes": [], "hosts": []}`, "unknown field"},
		{"a bracket after the value", `{"version": 1, "shell_escapes": []}]`, "data follows"},
		{"another version", `{"version": 2, "shell_escapes": []}`, "version 2"},
		{"no version", `{"shell_escapes": []}`, "version 0"},
		{"a file over 1 MiB", `{"version": 1, "shell_escapes": [` + entry + `]}` + strings.Repeat(" ", MaxFileBytes), "over 1 MiB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.file != "" {
				if err := os.WriteFile(filepath.Join(dir, DismissalsFile), []byte(tt.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := LoadDismissals(dir)
			if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("LoadDismissals error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}
