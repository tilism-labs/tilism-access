package localstate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTheAgentFilesTakeOnlyNamesInTheirGrammar(t *testing.T) {
	const dir = "/agent"
	hex := strings.Repeat("0f", 16)
	rows := []struct {
		name string
		call func(a, b string) (string, error)
		good [2]string
		want string
		bad  [][2]string
	}{
		{
			"a request", func(a, _ string) (string, error) { return RequestFile(dir, a) },
			[2]string{hex}, "/agent/requests/" + hex + ".json",
			[][2]string{{""}, {"../" + hex[:29]}, {strings.ToUpper(hex)}, {hex + "0"}, {hex[:31]}, {"r-" + hex[:30]}},
		},
		{
			"a routine certificate", func(a, _ string) (string, error) { return RoutineCertFile(dir, a) },
			[2]string{"deploy.web1"}, "/agent/routine/deploy.web1-cert.pub",
			[][2]string{{""}, {"../web1"}, {"deploy/web1"}, {"Deploy.web1"}, {"deploy.web1-"}, {"."}, {".."}, {"deploy.web1\n"}},
		},
		{
			"a routine ask", func(a, _ string) (string, error) { return RoutineAskFile(dir, a) },
			[2]string{"deploy.web1"}, "/agent/routine/deploy.web1-ask.json",
			[][2]string{{""}, {"a/b"}, {"deploy.web_1"}},
		},
		{
			"an approved certificate", func(a, b string) (string, error) { return ApprovedCertFile(dir, a, b) },
			[2]string{"root", "web1"}, "/agent/approved/root@web1-cert.pub",
			[][2]string{{"", "web1"}, {"ops", ""}, {"../ops", "web1"}, {"ops", "../web1"}, {"ops", "web1/x"}, {"ops@x", "web1"}, {"Ops", "web1"}, {"ops", "WEB1"},
				// The bytes that ssh reads as syntax in a config word, and a leading dash, in each half. A login with one of them
				// must never reach the config's Match line or its CertificateFile path.
				{"ops x", "web1"}, {"ops\nx", "web1"}, {`ops"x`, "web1"}, {"ops%h", "web1"}, {"ops$x", "web1"}, {"-oops", "web1"},
				{"ops", "web 1"}, {"ops", "web1\nx"}, {"ops", `web"1`}, {"ops", "web%h"}, {"ops", "web$x"}, {"ops", "-web1"}},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.call(tc.good[0], tc.good[1])
			if err != nil || got != tc.want {
				t.Errorf("the good name gave %q, %v; want %q", got, err, tc.want)
			}
			for _, b := range tc.bad {
				if got, err := tc.call(b[0], b[1]); err == nil {
					t.Errorf("%q and %q gave the path %q, want a refusal", b[0], b[1], got)
				}
			}
		})
	}
}

func TestListApprovedCertsNamesOnlyTheFilesItsLayoutMakes(t *testing.T) {
	dir := t.TempDir()
	approved := filepath.Join(dir, "approved")
	if err := os.Mkdir(approved, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	for _, name := range []string{"root@web1-cert.pub", "ops@web2-cert.pub", "Ops@web1-cert.pub", "ops@web1.pub", "ops@WEB1-cert.pub", "..-cert.pub", "x"} {
		if err := os.WriteFile(filepath.Join(approved, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range []error{os.Symlink(outside, filepath.Join(approved, "ops@web3-cert.pub")), os.Mkdir(filepath.Join(approved, "ops@web4-cert.pub"), 0o700)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := ListApprovedCerts(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range got {
		names = append(names, c.Account+"@"+c.Host+" "+c.Path)
	}
	want := []string{"ops@web2 " + filepath.Join(approved, "ops@web2-cert.pub"), "root@web1 " + filepath.Join(approved, "root@web1-cert.pub")}
	if !slices.Equal(names, want) {
		t.Errorf("ListApprovedCerts = %q, want %q", names, want)
	}
	if none, err := ListApprovedCerts(t.TempDir()); err != nil || none != nil {
		t.Errorf("a directory with no approved/ gave %v, %v, want nothing", none, err)
	}
	for i := range maxApprovedEntries {
		if err := os.WriteFile(filepath.Join(approved, fmt.Sprintf("x%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ListApprovedCerts(dir); err == nil {
		t.Errorf("a directory of over %d names was listed", maxApprovedEntries)
	}
}
