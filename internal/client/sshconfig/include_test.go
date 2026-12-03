package sshconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type layout struct{ home, state, spaced, link, other string }

func newLayout(t *testing.T) layout {
	t.Helper()
	root := t.TempDir()
	l := layout{
		home:   filepath.Join(root, "home"),
		state:  filepath.Join(root, "state"),
		spaced: filepath.Join(root, "my state"),
		link:   filepath.Join(root, "link"),
		other:  filepath.Join(root, "other"),
	}
	for _, state := range []string{l.state, l.spaced} {
		if err := os.MkdirAll(filepath.Join(state, "ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ConfigPath(state), []byte("Host probe\n  HostKeyAlias tilism-sentinel\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(l.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{l.link: l.state, filepath.Join(l.home, "st"): l.state, filepath.Join(l.home, ".ssh", "st2"): filepath.Join(l.state, "ssh")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l layout) configFor(spaced bool) string {
	if spaced {
		return ConfigPath(l.spaced)
	}
	return ConfigPath(l.state)
}

func (l layout) fill(s string) string {
	lines := IncludeLines(ConfigPath(l.spaced))
	return strings.NewReplacer("LINES", lines[0]+"\n"+lines[1]+"\n", "STATE", l.state, "SPACED", l.spaced, "LINK", l.link, "OTHER", l.other).Replace(s)
}

var presentRows = []struct {
	name    string
	file    string
	spaced  bool
	present bool
	ssh     bool
}{
	{name: "first line", file: "Include STATE/ssh/config\n", present: true, ssh: true},
	{name: "= and case", file: "include=STATE/ssh/config\nINCLUDE = OTHER\n", present: true, ssh: true},
	{name: "after comments and blank lines, quoted with a space", file: "# x\n\n  \tInclude \"SPACED/ssh/config\"\n", spaced: true, present: true, ssh: true},
	{name: "2 arguments", file: "Include OTHER STATE/ssh/config\n", present: true, ssh: true},
	{name: "through a symlink", file: "Include LINK/ssh/config\n", present: true, ssh: true},
	{name: "~ is the home", file: "Include ~/st/ssh/config\n", present: true},
	{name: "a relative argument is under ~/.ssh", file: "Include st2/config\n", present: true},
	{name: "CRLF line ends", file: "# x\r\nInclude STATE/ssh/config\r\n", present: true, ssh: true},
	{name: "a comment after the argument", file: "Include STATE/ssh/config # here\n", present: true, ssh: true},
	{name: "the 2 lines that Tilism Access writes, for a path with a space", file: "LINES", spaced: true, present: true, ssh: true},
	{name: "after an option, as p0.1 wrote it", file: "HostKeyAlias theirs\nInclude STATE/ssh/config\n", ssh: true},
	{name: "inside a Host block that matches", file: "Host *\nInclude STATE/ssh/config\n"},
	{name: "inside a Host block that doesn't", file: "Host other\nInclude STATE/ssh/config\n", ssh: true},
	{name: "after Match all", file: "Match all\nInclude STATE/ssh/config\n"},
	{name: "another file", file: "Include OTHER\n", ssh: true},
	{name: "an argument with a quote that is never closed", file: "Include \"STATE/ssh/config\n"},
	{name: "empty", file: "", ssh: true},
}

func TestPresentReadsTheFileAsSSHDoes(t *testing.T) {
	l := newLayout(t)
	for _, tc := range presentRows {
		t.Run(tc.name, func(t *testing.T) {
			path := l.configFor(tc.spaced)
			if got := Present([]byte(l.fill(tc.file)), l.home, path); got != tc.present {
				t.Errorf("Present = %v, want %v", got, tc.present)
			}
		})
	}
}

func TestPresentResolvesOnlyTheFirstArguments(t *testing.T) {
	l := newLayout(t)
	path := ConfigPath(l.state)
	for _, tc := range []struct {
		name    string
		before  int
		present bool
	}{
		{"the last argument that is resolved", maxIncludeArgs - 1, true},
		{"the first argument past the cap", maxIncludeArgs, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := "Include " + strings.Repeat(l.other+" ", tc.before) + path + "\n"
			if got := Present([]byte(file), l.home, path); got != tc.present {
				t.Errorf("Present = %v, want %v", got, tc.present)
			}
		})
	}
}

func TestPresentAgreesWithSSH(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	l := newLayout(t)
	for _, tc := range presentRows {
		if !tc.ssh {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(cfg, []byte(l.fill(tc.file)), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), sshPath, "-G", "-F", cfg, "probe") //nolint:gosec // G204: the test's own ssh line, on files in its temporary directory
			cmd.Env = []string{"HOME=" + l.home}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("ssh -G: %v", err)
			}
			applied := strings.Contains(string(out), "\nhostkeyalias tilism-sentinel\n")
			path := l.configFor(tc.spaced)
			if says := Present([]byte(l.fill(tc.file)), l.home, path); applied != says {
				t.Errorf("ssh applies Tilism Access's config = %v, and Present says %v, for\n%s", applied, says, l.fill(tc.file))
			}
		})
	}
}

func TestIncludeLinesQuoteOnlyAPathWithASpace(t *testing.T) {
	tests := []struct {
		path string
		want [2]string
	}{
		{"/s/ssh/config", [2]string{"Include /s/ssh/config", "# added by Tilism Access; delete both lines to undo"}},
		{"/my state/ssh/config", [2]string{`Include "/my state/ssh/config"`, "# added by Tilism Access; delete both lines to undo"}},
	}
	for _, tc := range tests {
		if got := IncludeLines(tc.path); got != tc.want {
			t.Errorf("IncludeLines(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}
