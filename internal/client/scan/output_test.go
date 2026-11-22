package scan

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

func TestWriteReportReplacesAWideFileWithAnOwnerOnlyOne(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.html")
	if err := os.WriteFile(file, []byte("old"), 0o644); err != nil { //nolint:gosec // G306: the wide mode is what WriteReport must replace
		t.Fatal(err)
	}
	if err := WriteReport(file, []HostReport{{Name: "web1"}}, testNow); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v, want 0600", file, info.Mode().Perm())
	}
}

func TestHostTextIsEscapedInTheReportAndQuotedOnTheTerminal(t *testing.T) {
	evil := "<script>alert(1)</script>\x1b[31m"
	way := Way{Account: "alice", Kind: "key", Name: evil, Fingerprint: "SHA256:abc"}
	reports := []HostReport{{Name: "web1", Ways: []Way{way}, CantRead: []Unread{{"keys", evil}}}, {Name: "web2", Ways: []Way{way}}}
	page, err := HTML(append(reports, HostReport{Name: "web3", Skipped: evil}), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert(1)") {
		t.Error("the page holds a host's text unescaped")
	}
	if text := Summary(reports, "", testNow); strings.Contains(text, "\x1b") || !strings.Contains(text, `\x1b[31m`) {
		t.Errorf("the summary holds a host's control character unquoted: %q", text)
	}
}

func TestWriteInventoryReplacesAWideFileWithAnOwnerOnlyOne(t *testing.T) {
	file := filepath.Join(t.TempDir(), "web1.json")
	if err := os.WriteFile(file, []byte("old"), 0o644); err != nil { //nolint:gosec // G306: the wide mode is what WriteInventory must replace
		t.Fatal(err)
	}
	if err := WriteInventory(filepath.Dir(file), Host{Name: "web1"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v, want 0600", file, info.Mode().Perm())
	}
}

func TestWriteInventoryRefusesANameThatCouldLeaveTheDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "inv")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a/b", "../web1", "..", ".", ".hidden", "-web1", "", "web1/../../x", "web 1"} {
		if err := WriteInventory(dir, Host{Name: name}); !errors.Is(err, ErrBadName) {
			t.Errorf("WriteInventory(%q) = %v, want ErrBadName", name, err)
		}
	}
	for _, d := range []string{base, dir} {
		if entries, _ := os.ReadDir(d); len(entries) > 1 || (d == dir && len(entries) > 0) {
			t.Errorf("%s holds %d entries after the refusals", d, len(entries))
		}
	}
}
