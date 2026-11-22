package enrol

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
)

func TestHostKeyRefusesWhatIsNotOneEd25519KeyLine(t *testing.T) {
	ed25519Line := enroltest.KeyLine(enroltest.NewSigner(t).PublicKey())
	tests := map[string]string{
		"nothing":            "",
		"text":               "cat: no such file\n",
		"another key type":   enroltest.KeyLine(enroltest.NewECDSASigner(t).PublicKey()),
		"2 lines":            ed25519Line + ed25519Line,
		"a key with options": `command="x" ` + ed25519Line,
	}
	for name, out := range tests {
		if _, err := hostKey([]byte(out)); !errors.Is(err, hosts.ErrNotEd25519) {
			t.Errorf("hostKey(%s) = %v, want ErrNotEd25519", name, err)
		}
	}
	if _, err := hostKey([]byte(ed25519Line)); err != nil {
		t.Errorf("hostKey(an ed25519 key line) = %v", err)
	}
}

func TestSavedKeyRefusesWhatIsNotOneEd25519Key(t *testing.T) {
	a, b := enroltest.KeyLine(enroltest.NewSigner(t).PublicKey()), enroltest.KeyLine(enroltest.NewSigner(t).PublicKey())
	refused := map[string]string{
		"nothing":          "",
		"another key type": "host " + enroltest.KeyLine(enroltest.NewECDSASigner(t).PublicKey()),
		"2 keys":           "host " + a + "other " + b,
	}
	for name, file := range refused {
		if _, err := savedKey([]byte(file)); !errors.Is(err, hosts.ErrNotEd25519) {
			t.Errorf("savedKey(%s) = %v, want ErrNotEd25519", name, err)
		}
	}
	if _, err := savedKey([]byte("host " + a + "[127.0.0.1]:22 " + a)); err != nil {
		t.Errorf("savedKey(the same key under 2 names) = %v", err)
	}
}

func TestParseConfigDumpRefusesWhatItCannotSearch(t *testing.T) {
	dump := func(lines ...string) string { return strings.Join(lines, "\n") + "\n" }
	refused := map[string]string{
		"no host name":                   dump("port 22"),
		"port 0":                         dump("hostname h", "port 0"),
		"a file name that ssh printed 2": dump("hostname h", "port 22", "userknownhostsfile /home/a b/.ssh/known_hosts"),
	}
	for name, text := range refused {
		if _, _, err := parseConfigDump(text); err == nil {
			t.Errorf("parseConfigDump(%s) was read", name)
		}
	}
	tests := []struct {
		name, dump, wantLookup string
		wantFiles              []string
	}{
		{"the default port", dump("hostname h", "port 22", "userknownhostsfile /a/kh /a/kh2", "globalknownhostsfile none"), "h", []string{"/a/kh", "/a/kh2"}},
		{"another port", dump("hostname h", "port 2222", "globalknownhostsfile /etc/g"), "[h]:2222", []string{"/etc/g"}},
		{"an alias on another port, which ssh looks up as it is", dump("hostname h", "port 2222", "hostkeyalias al", "globalknownhostsfile /etc/g"), "al", []string{"/etc/g"}},
	}
	for _, tt := range tests {
		lookup, files, err := parseConfigDump(tt.dump)
		if err != nil || lookup != tt.wantLookup || !slices.Equal(files, tt.wantFiles) {
			t.Errorf("parseConfigDump(%s) = %q, %q, %v, want %q, %q", tt.name, lookup, files, err, tt.wantLookup, tt.wantFiles)
		}
	}
}
