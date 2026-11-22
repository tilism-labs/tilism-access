package progtab

import (
	"slices"
	"testing"
)

func TestLookupMatchesAProgramByItsBaseNameInLowerCaseWithoutItsVersionOrSuffix(t *testing.T) {
	for _, row := range []struct{ path, want string }{
		{"/usr/bin/PERL", "perl"},
		{"/usr/bin/python3.12", "python"},
		{"/lib64/ld-linux-x86-64.so.2", "ld-linux-x86-64"},
		{"/usr/bin/luajit-2.1.0-beta3", "luajit"},
		{"/usr/bin/systemd-run", "systemd-run"},
		{"/usr/bin/cat", ""},
	} {
		if got, _, _ := Lookup(row.path); got != row.want {
			t.Errorf("Lookup(%q) = %q; want %q", row.path, got, row.want)
		}
	}
}

func TestReadEndsTheOptionsWhereTheProgramsOwnParserDoes(t *testing.T) {
	for _, row := range []struct {
		name, program string
		words         []string
		want          []Kind
		isolated      bool
	}{
		{"an option after an operand of a program that permutes", "psql", []string{"db", "-f", "/x.sql"}, []Kind{Value, Script}, false},
		{"an option after an operand of one that does not", "bash", []string{"/x.sh", "-i"}, []Kind{Script, Value}, false},
		{"an isolating option after inline code that ends the options", "python3", []string{"-c", "pass", "-I"}, []Kind{Code, Value}, false},
		{"a lone dash that is an option", "su", []string{"-", "web", "-c", "/x"}, []Kind{Value, Command}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, p, _ := Lookup(row.program)
			got, isolated, bad := p.Read(row.words)
			var kinds []Kind
			for _, w := range got {
				kinds = append(kinds, w.Kind)
			}
			if !slices.Equal(kinds, row.want) || isolated != row.isolated || bad.Rule != "" {
				t.Errorf("Read(%q) = %v, %v, %+v; want %v, %v", row.words, kinds, isolated, bad, row.want, row.isolated)
			}
		})
	}
}

func TestBesideScriptGivesWhatEachInterpreterLoadsFromBesideItsScript(t *testing.T) {
	for _, row := range []struct {
		name, program, script, resolved string
		dirs, files                     []string
	}{
		{"python's sys.path[0] is the resolved directory", "python3", "/opt/a/link.py", "/srv/b/job.py", []string{"/srv/b"}, nil},
		{"node's chain, which skips node_modules inside a node_modules", "node", "/opt/app/main.js", "/srv/node_modules/app/main.js",
			[]string{"/srv/node_modules/app", "/srv/node_modules/app/node_modules", "/srv/node_modules", "/node_modules"},
			[]string{"/srv/node_modules/app/package.json", "/srv/node_modules/package.json", "/srv/package.json", "/package.json"}},
		{"php's script directory as written and resolved", "php", "/opt/a/link.php", "/srv/b/job.php", []string{"/opt/a", "/srv/b"}, nil},
		{"php's directory when a link leaves it", "php", "/opt/a/link.php", "/opt/a/job.php", []string{"/opt/a"}, nil},
		{"perl, which finds nothing beside its script", "perl", "/opt/a/job.pl", "/opt/a/job.pl", nil, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, p, _ := Lookup(row.program)
			dirs, files := p.BesideScript(row.script, row.resolved)
			if !slices.Equal(dirs, row.dirs) || !slices.Equal(files, row.files) {
				t.Errorf("BesideScript(%q, %q) = %q, %q; want %q, %q", row.script, row.resolved, dirs, files, row.dirs, row.files)
			}
		})
	}
}

func TestSkimTakesWhatReadRefusesAsAFlagAndReadsOn(t *testing.T) {
	for _, row := range []struct {
		name, program string
		words         []string
		want          []Kind
		at            []int
	}{
		{"a letter of a cluster that the table does not know, before one it knows", "bash", []string{"-lc", "/x"}, []Kind{Command}, []int{1}},
		{"a long option that the table does not know, with its value", "perl", []string{"--frob=1", "-I/x"}, []Kind{Path}, []int{1}},
		{"an option whose value is missing", "perl", []string{"-e"}, nil, nil},
		{"an operand of a program that takes none", "xterm", []string{"-T", "t", "/x"}, []Kind{Value, Name}, []int{1, 2}},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, p, _ := Lookup(row.program)
			var kinds []Kind
			var at []int
			for _, w := range p.Skim(row.words) {
				kinds, at = append(kinds, w.Kind), append(at, w.At)
			}
			if _, _, bad := p.Read(row.words); bad.Rule == "" || !slices.Equal(kinds, row.want) || !slices.Equal(at, row.at) {
				t.Errorf("Skim(%q) = %v at %v, and Read refuses %+v; want %v at %v, and a refusal", row.words, kinds, at, bad, row.want, row.at)
			}
		})
	}
}
