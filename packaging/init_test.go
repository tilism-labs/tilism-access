package packaging_test

import (
	"embed"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The scripts and the cron file are text that no code reads, and a host runs them as root, so these tests hold the lines
// that decide who runs what. They run no script: nothing here may reach a host.

//go:embed cron freebsd linux opnsense install.sh uninstall.sh
var tree embed.FS

const (
	rollbackNote = `echo "Tilism Access: run 'tlmaccess host remove', or 'sudo tlmaccess-apply rollback' on this host, ` +
		`then remove the package again." >&2`

	rcd     = "freebsd/tilism_access"
	syshook = "opnsense/99-tilism-access"
	sysv    = "linux/tlmaccess-syncd.sysvinit"
	cron    = "cron/tilism-access.cron"
	cronBSD = "cron/tilism-access.freebsd.cron"
	install = "freebsd/+PRE_INSTALL"
	remove  = "freebsd/+PRE_DEINSTALL"

	linuxInstall   = "install.sh"
	linuxUninstall = "uninstall.sh"
)

type row struct{ file, needle, want string }

// check fails for each row whose file has no line or more than 1 line with its needle, since a guard that a second line
// could undo has no 1 line to hold to, and for each row whose line is not want.
func check(t *testing.T, rows []row) {
	t.Helper()
	for _, r := range rows {
		raw, err := tree.ReadFile(r.file)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, r.needle) {
				lines = append(lines, strings.TrimLeft(line, "\t "))
			}
		}
		if len(lines) != 1 || lines[0] != r.want {
			t.Errorf("%s: the lines with %q are %q, want exactly %q", r.file, r.needle, lines, r.want)
		}
	}
}

var (
	removesWord = regexp.MustCompile(`(^|[\s;&|(])rm(\s|$)`)
	dropInText  = regexp.MustCompile(`(?i)10-tlmaccess|sshd_config|dropin`)
)

// A package script that removed the drop-in or ran rollback would be a second code that decides which link is tlmaccess's,
// and would act on a host the operator did not touch.
func TestNoScriptRemovesTheDropInOrRunsRollback(t *testing.T) {
	err := fs.WalkDir(tree, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := tree.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimLeft(line, "\t ")
			switch {
			case strings.HasPrefix(line, "#"):
			case removesWord.MatchString(line) && dropInText.MatchString(line):
				t.Errorf("%s removes the drop-in: %q", path, line)
			case strings.Contains(line, "rollback") && line != rollbackNote:
				t.Errorf("%s runs or names rollback other than as the note to the operator: %q", path, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
