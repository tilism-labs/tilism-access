package nss

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

func reader(host fs.FS, table map[string]string, code int) Reader {
	f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
		if code != 0 {
			return nil, runnertest.Exit{Code: code}
		}
		if out, ok := table[strings.Join(append([]string{c.Name}, c.Args...), " ")]; ok {
			return []byte(out), nil
		}
		return nil, runnertest.Exit{Code: 2}
	}}
	return Reader{Runner: f, Host: host}
}

func TestGetentDoesNotCallAKeyAbsentWhenAnUnreachableSourceCouldHaveCausedExit2(t *testing.T) {
	for _, row := range []struct {
		name, nsswitch, passwd string
		want                   error
	}{
		{"local sources and an action between them", "passwd: files [NOTFOUND=return] systemd\n", "", nil},
		{"a directory source for passwd", "# comment\npasswd: files sss\ngroup: files\n", "", ErrRead},
		{"compat with no + or - line and no passwd_compat line, which is the files", "passwd: compat\n", "root:x:0:0::/root:/bin/sh\n", nil},
		{"compat with a + line and no passwd_compat line, which glibc reads as nis", "passwd: compat\n", "root:x:0:0::/root:/bin/sh\n+@staff:::::::\n", ErrRead},
		{"compat with a + line after a form feed, which glibc skips as a blank", "passwd: compat\n", "\f+@staff:::::::\n", ErrRead},
		{"compat with a + line whose passwd_compat is files", "passwd: compat\npasswd_compat: files\n", "  +@staff:::::::\n", nil},
		{"compat with a + line whose passwd_compat is a directory", "passwd: compat\npasswd_compat: files sss\n", "+@staff:::::::\n", ErrRead},
		{"compat with a - line, whatever passwd_compat is", "passwd: compat\npasswd_compat: files\n", "-web:::::::\n", ErrRead},
	} {
		t.Run(row.name, func(t *testing.T) {
			host := fstest.MapFS{"etc/nsswitch.conf": {Data: []byte(row.nsswitch)}, "etc/passwd": {Data: []byte(row.passwd)}}
			entry, found, err := reader(host, nil, 2).Getent(context.Background(), "passwd", "web")
			if !errors.Is(err, row.want) || found || entry != "" {
				t.Errorf("Getent = %q, %v, %v; want absent with error %v", entry, found, err, row.want)
			}
		})
	}
}

func TestLookupKeepsTheEntriesOfARunThatLacksAKeyAndSaysWhyTheKeyIsNotAbsent(t *testing.T) {
	for _, row := range []struct {
		name, nsswitch string
		exit           int
		want           error
	}{
		{"local sources", "passwd: files\n", 2, nil},
		{"a directory source", "passwd: files sss\n", 2, ErrRead},
		{"a run that exited 0 and printed fewer entries than keys", "passwd: files\n", 0, ErrUnprinted},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				if !slices.Equal(c.Args, []string{"passwd", "web", "gone"}) {
					return nil, runnertest.Exit{Code: 1}
				}
				var status error
				if row.exit != 0 {
					status = runnertest.Exit{Code: row.exit}
				}
				return []byte("web:x:1000:1000::/home/web:/bin/sh\n"), status
			}}
			r := Reader{Runner: f, Host: fstest.MapFS{"etc/nsswitch.conf": {Data: []byte(row.nsswitch)}}}
			got, err := r.Lookup(context.Background(), "passwd", []string{"web", "gone"})
			if !errors.Is(err, row.want) || (err == nil) != (row.want == nil) || !slices.Equal(got, []string{"web:x:1000:1000::/home/web:/bin/sh"}) {
				t.Errorf("Lookup = %q, %v; want web's entry and the error %v", got, err, row.want)
			}
		})
	}
}

func TestGetentFailsOnAnyExitButTheKeyNotFound(t *testing.T) {
	if _, _, err := reader(fstest.MapFS{}, nil, 1).Getent(context.Background(), "passwd", "web"); err == nil {
		t.Error("Getent after exit status 1 = no error, want one")
	}
}

func TestEntriesAreWhatGetentListsAndTheLocalFileHasAndFailWhenGetentFails(t *testing.T) {
	host := fstest.MapFS{"etc/passwd": {Data: []byte("local:x:0:0::/:/bin/sh\n")}}
	table := map[string]string{"getent passwd": "dir:x:0:0::/:/bin/sh\n"} //nolint:gosec // G101: "passwd" is the getent database, and no value here is a credential
	got, err := reader(host, table, 0).Entries(context.Background(), "passwd")
	if err != nil || !slices.Contains(got, "dir:x:0:0::/:/bin/sh") || !slices.Contains(got, "local:x:0:0::/:/bin/sh") {
		t.Errorf("Entries = %q, %v; want the directory's line and the local file's", got, err)
	}
	if got, err := reader(host, nil, 1).Entries(context.Background(), "passwd"); err == nil {
		t.Errorf("Entries after a failed getent = %q, no error, want one", got)
	}
}

func TestUIDsKeepUID0ForANameThatAnotherLineGivesAnotherUID(t *testing.T) {
	host := fstest.MapFS{"etc/passwd": {Data: []byte("toor:x:1001:0::/:/bin/sh\n")}}
	table := map[string]string{"getent passwd": "toor:x:0:0::/:/bin/sh\n"} //nolint:gosec // G101: "passwd" is the getent database, and no value here is a credential
	if got, err := reader(host, table, 0).UIDs(context.Background()); err != nil || got["toor"] != 0 || len(got) != 1 {
		t.Errorf("UIDs = %v, %v; want toor with uid 0", got, err)
	}
}

func TestAccountsAreUnlistedWhenASourceOfPasswdMayNotListThemAll(t *testing.T) {
	table := map[string]string{"getent passwd": "web:x:1000:1000::/:/bin/sh\ndeploy:x:1001:1001::/:/bin/sh\n"} //nolint:gosec // G101: "passwd" is the getent database, and no value here is a credential
	both := []string{"deploy", "web"}
	for _, row := range []struct {
		name, nsswitch string
		machined       bool
		want           []string
		wantUnlisted   bool
	}{
		{"files", "passwd: files\n", false, both, false},
		{"systemd with no machined, the stock host", "passwd: files systemd\n", false, both, false},
		{"systemd with machined's userdb service", "passwd: files systemd\n", true, both, true},
		{"sssd", "passwd: files sss\n", false, nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			host := fstest.MapFS{"etc/nsswitch.conf": {Data: []byte(row.nsswitch)}}
			if row.machined {
				host[machinedUserDB] = &fstest.MapFile{Mode: fs.ModeSocket}
			}
			got, unlisted, err := reader(host, table, 0).Accounts(context.Background())
			if err != nil || unlisted != row.wantUnlisted || !slices.Equal(got, row.want) {
				t.Errorf("Accounts = %q, %v, %v; want %q, unlisted %v", got, unlisted, err, row.want, row.wantUnlisted)
			}
		})
	}
}

func TestLocalPasswdIsTheFirstLineOfTheLocalFile(t *testing.T) {
	for _, tc := range []struct {
		name, file, want string
		found            bool
	}{
		{"a line after blanks, before another of the same name", " \taarajh:x:1000:1000::/home/aarajh:/bin/bash\naarajh:x:0:0::/:/bin/sh\n", "aarajh:x:1000:1000::/home/aarajh:/bin/bash", true},
		{"a file that names another account whose name starts the same", "aarajh2:x:1001:1001::/home/aarajh2:/bin/bash\n", "", false},
		{"no file", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := fstest.MapFS{}
			if tc.file != "" {
				host["etc/passwd"] = &fstest.MapFile{Data: []byte(tc.file)}
			}
			got, found, err := reader(host, nil, 0).LocalPasswd("aarajh")
			if got != tc.want || found != tc.found || err != nil {
				t.Errorf("LocalPasswd = %q, %v, %v; want %q, %v", got, found, err, tc.want, tc.found)
			}
		})
	}
}
