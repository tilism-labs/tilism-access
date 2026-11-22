package sshdconf

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/regfile"
)

const (
	sshdConfig   = "/etc/ssh/sshd_config"
	dropIn       = "/etc/ssh/sshd_config.d/10-tlmaccess.conf"
	other        = "/etc/ssh/sshd_config.d/20-other.conf"
	debianConfig = "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func hostFiles(t *testing.T, files map[string]string, setup func(root string)) fs.FS {
	t.Helper()
	root := t.TempDir()
	for p, text := range files {
		must(t, os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755))  //nolint:gosec // G301: a test fixture
		must(t, os.WriteFile(filepath.Join(root, p), []byte(text), 0o644)) //nolint:gosec // G306: a test fixture
	}
	if setup != nil {
		setup(root)
	}
	return regfile.FS(root)
}

func TestGlobStopsAtMoreMatchesThanItsLimit(t *testing.T) {
	host := fstest.MapFS{"d/a.conf": {}, "d/b.conf": {}, "d/c.conf": {}}
	for _, row := range []struct {
		name  string
		limit int
		fail  bool
	}{
		{"as many matches as the limit", 3, false},
		{"1 more match than the limit", 2, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := Glob(host, "/d/*.conf", row.limit)
			if (err != nil) != row.fail || (err == nil && len(got) != 3) {
				t.Errorf("Glob = %v, %v; want failure %v", got, err, row.fail)
			}
		})
	}
}

func TestGlobSkipsDotNamesUnlessThePatternNamesOne(t *testing.T) {
	host := fstest.MapFS{"d/a.conf": {}, "d/.b.conf": {}}
	for _, row := range []struct {
		pattern string
		want    []string
	}{
		{"/d/*.conf", []string{"/d/a.conf"}},
		{"/d/.*.conf", []string{"/d/.b.conf"}},
		{`/d/\.*.conf`, []string{"/d/.b.conf"}},
	} {
		got, err := Glob(host, row.pattern, 10)
		if err != nil || !slices.Equal(got, row.want) {
			t.Errorf("Glob(%q) = %v, %v; want %v", row.pattern, got, err, row.want)
		}
	}
}

func TestCandidateSwapsTheStagedDropInForTheLiveOneAndRefusesWhatItCannotJudge(t *testing.T) {
	garbled := func(root string) {
		must(t, os.MkdirAll(filepath.Join(root, "etc/ssh/sshd_config.d"), 0o755))              //nolint:gosec // G301: a test fixture
		must(t, os.WriteFile(filepath.Join(root, dropIn), []byte("not a drop-in\x00"), 0o644)) //nolint:gosec // G306: a test fixture
	}
	dangling := func(root string) {
		must(t, os.MkdirAll(filepath.Join(root, "etc/ssh/sshd_config.d"), 0o755)) //nolint:gosec // G301: a test fixture
		must(t, os.Symlink("gone", filepath.Join(root, dropIn)))
	}
	aliased := func(root string) { must(t, os.Symlink("sshd_config.d", filepath.Join(root, "etc/ssh/alias.d"))) }
	pipe := func(root string) {
		must(t, os.MkdirAll(filepath.Join(root, "etc/ssh/extra.d"), 0o755)) //nolint:gosec // G301: a test fixture
		must(t, syscall.Mkfifo(filepath.Join(root, "etc/ssh/extra.d/a.conf"), 0o644))
	}
	linkedAlias := func(root string) {
		must(t, os.MkdirAll(filepath.Join(root, "etc/ssh/sshd_config.d"), 0o755)) //nolint:gosec // G301: a test fixture
		must(t, os.Symlink(filepath.Join(root, "var/lib/tlmaccess/g1/10-tlmaccess.conf"), filepath.Join(root, dropIn)))
		must(t, os.Symlink(filepath.Join(root, dropIn), filepath.Join(root, "etc/ssh/sshd_config.d/99-x.conf")))
	}
	extra := "Include /etc/ssh/extra.d/*.conf\n" + debianConfig
	for _, tc := range []struct {
		name  string
		files map[string]string
		setup func(root string)
		want  string
	}{
		{"a live link that leads nowhere", map[string]string{sshdConfig: debianConfig, other: "X\n"}, dangling,
			"Port 22\nInclude $DROPIN\nInclude " + other + "\nUsePAM yes\n"},
		{"a live drop-in that is damaged", map[string]string{sshdConfig: debianConfig, other: "X\n"}, garbled,
			"Port 22\nInclude $DROPIN\nInclude " + other + "\nUsePAM yes\n"},
		{"no link yet, so the staged file takes its place in the name order", map[string]string{sshdConfig: debianConfig, other: "X\n", "/etc/ssh/sshd_config.d/05-first.conf": "Y\n"}, nil,
			"Port 22\nInclude /etc/ssh/sshd_config.d/05-first.conf\nInclude $DROPIN\nInclude " + other + "\nUsePAM yes\n"},
		{"a relative glob and a pattern that matches only the drop-in", map[string]string{sshdConfig: "Include sshd_config.d/1*.conf\nPort 22\n"}, nil,
			"Include $DROPIN\nPort 22\n"},
		{"an Include that does not reach the drop-in stays as it is", map[string]string{sshdConfig: extra, "/etc/ssh/extra.d/a.conf": "Z\n"}, nil,
			"Include /etc/ssh/extra.d/*.conf\nPort 22\nInclude $DROPIN\nUsePAM yes\n"},
		{"a dot-file in the drop-in directory, which sshd does not read", map[string]string{sshdConfig: debianConfig, other: "X\n", "/etc/ssh/sshd_config.d/.old.conf": "Include \"q\"\n"}, dangling,
			"Port 22\nInclude $DROPIN\nInclude " + other + "\nUsePAM yes\n"},
		{"the drop-in's directory reached through a link", map[string]string{sshdConfig: "Include /etc/ssh/alias.d/*.conf\n", dropIn: "A\n"}, aliased,
			"Include $DROPIN\n"},
		{"the drop-in reached through a link under another name", map[string]string{sshdConfig: debianConfig, "/var/lib/tlmaccess/g1/10-tlmaccess.conf": "A\n"}, linkedAlias,
			"Port 22\nInclude $DROPIN\nInclude $DROPIN\nUsePAM yes\n"},
		{"a main config that never reads the drop-in", map[string]string{sshdConfig: "Port 22\nInclude /etc/ssh/extra.d/*.conf\n"}, nil, ""},
		{"an included file that reads the drop-in itself", map[string]string{sshdConfig: debianConfig + "Include /etc/ssh/extra.d/*.conf\n", "/etc/ssh/extra.d/a.conf": "Include /etc/ssh/sshd_config.d/*.conf\n"}, nil, ""},
		{"a file name that holds a line break, which would write a directive", map[string]string{sshdConfig: debianConfig, "/etc/ssh/sshd_config.d/30-a\nPermitRootLogin yes.conf": "X\n"}, nil, ""},
		{"a file name that holds a single quote, which sshd reads as a quote", map[string]string{sshdConfig: debianConfig, "/etc/ssh/sshd_config.d/30-a'b'.conf": "X\n"}, nil, ""},
		{"a file name that holds a glob character", map[string]string{sshdConfig: debianConfig, "/etc/ssh/sshd_config.d/30-a[1].conf": "X\n"}, nil, ""},
		{"an included file that is a pipe, which reading would wait on", map[string]string{sshdConfig: extra}, pipe, ""},
		{"an included file past the size bound", map[string]string{sshdConfig: extra, "/etc/ssh/extra.d/a.conf": strings.Repeat("#", MaxFileSize+1)}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Reader{FS: hostFiles(t, tc.files, tc.setup), Main: sshdConfig, DropIn: dropIn}
			type result struct {
				got string
				err error
			}
			done := make(chan result, 1)
			go func() {
				got, err := r.Candidate("$DROPIN")
				done <- result{got, err}
			}()
			select {
			case res := <-done:
				if (res.err != nil) != (tc.want == "") || res.got != tc.want {
					t.Errorf("Candidate = %q, %v; want %q", res.got, res.err, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Candidate is waiting on a file that is not a regular one")
			}
		})
	}
}

func TestSettingsKeepsAListValueWholeAndSplitsAnOptionIntoItsWords(t *testing.T) {
	for _, row := range []struct {
		out, keyword string
		want         []string
	}{
		{"denygroups domain  admins\ndenygroups wheel\n", "denygroups", []string{"domain  admins", "wheel"}},
		{"authenticationmethods publickey,password  publickey\n", "authenticationmethods", []string{"publickey,password", "publickey"}},
	} {
		if got := Settings([]byte(row.out))[row.keyword]; !slices.Equal(got, row.want) {
			t.Errorf("Settings(%q)[%s] = %q, want %q", row.out, row.keyword, got, row.want)
		}
	}
}

func TestFirstNamesTheGlobalLineThatSshdReadsBeforeTheDropIn(t *testing.T) {
	const extra = "/etc/ssh/extra.d/a.conf"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  Site
	}{
		{"a file that the drop-in's directory sorts first", map[string]string{sshdConfig: debianConfig, "/etc/ssh/sshd_config.d/05-a.conf": "Port 2\nRevokedKeys none\n"},
			Site{"/etc/ssh/sshd_config.d/05-a.conf", 2}},
		{"a Match block before a global line of the file that included it", map[string]string{
			sshdConfig: "Include /etc/ssh/extra.d/*.conf\nRevokedKeys /x\n" + debianConfig, extra: "Match User a\nRevokedKeys /y\n"},
			Site{sshdConfig, 2}},
		{"a line after the drop-in", map[string]string{sshdConfig: debianConfig + "RevokedKeys /x\n"}, Site{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Reader{FS: hostFiles(t, tc.files, nil), Main: sshdConfig, DropIn: dropIn}
			got, found, err := r.First("revokedkeys")
			if err != nil || got != tc.want || found != (tc.want != Site{}) {
				t.Errorf("First = %+v, %v, %v; want %+v", got, found, err, tc.want)
			}
		})
	}
}
