package testvectors

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func manifest(t *testing.T, entries ...Entry) []byte {
	t.Helper()
	b, err := canon.Encode(Manifest{Cases: canon.NewList(entries...)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entry(t *testing.T, id string, files map[string]string) Entry {
	t.Helper()
	return Entry{Files: filesOf(t, files), ID: id, Source: SourceAuthored, Want: Accept}
}

func filesOf(t *testing.T, files map[string]string) canon.Entries[string] {
	t.Helper()
	var pairs []canon.Entry[string]
	for role, p := range files {
		pairs = append(pairs, canon.Entry[string]{Name: role, Value: p})
	}
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLoadRefusesWhatItCannotTrust(t *testing.T) {
	good := fstest.MapFS{"f/a.txt": {Data: []byte("a")}, "keys/k.pub": {Data: []byte("k")}}
	withManifest := func(raw []byte) fstest.MapFS {
		fsys := fstest.MapFS{"f/manifest.json": {Data: raw}}
		for name, file := range good {
			fsys[name] = file
		}
		return fsys
	}
	for _, tc := range []struct {
		name string
		fsys fs.FS
		want error
	}{
		{"a case that names a file that is absent", withManifest(manifest(t, entry(t, "x", map[string]string{"msg": "gone.txt"}))), fs.ErrNotExist},
		{"a manifest that is not canonical", withManifest([]byte(`{"cases": []}`)), canon.ErrNotCanonical},
		{"a family with no manifest", fstest.MapFS{}, fs.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadFS(tc.fsys, "f"); !errors.Is(err, tc.want) {
				t.Errorf("LoadFS: got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLoadRefusesTwoCasesWithOneID(t *testing.T) {
	fsys := fstest.MapFS{
		"f/a.txt":         {Data: []byte("a")},
		"f/manifest.json": {Data: manifest(t, entry(t, "x", map[string]string{"msg": "a.txt"}), entry(t, "x", map[string]string{"msg": "a.txt"}))},
	}
	if _, err := LoadFS(fsys, "f"); !errors.Is(err, ErrDuplicateID) {
		t.Errorf("LoadFS error = %v; want %v", err, ErrDuplicateID)
	}
}

func TestLoadReadsEachFileForItsRole(t *testing.T) {
	fsys := fstest.MapFS{
		"keys/k.pub":      {Data: []byte("key")},
		"f/m.txt":         {Data: []byte("msg")},
		"f/manifest.json": {Data: manifest(t, entry(t, "x", map[string]string{"pub": "../keys/k.pub", "msg": "m.txt"}))},
	}
	cases, err := LoadFS(fsys, "f")
	if err != nil || len(cases) != 1 {
		t.Fatalf("LoadFS: %v, %d cases", err, len(cases))
	}
	if string(cases[0].File("pub")) != "key" || string(cases[0].File("msg")) != "msg" || cases[0].File("sig") != nil {
		t.Errorf("files: pub %q, msg %q, sig %q", cases[0].File("pub"), cases[0].File("msg"), cases[0].File("sig"))
	}
}

func TestParseVersionsRefusesATableItCannotRead(t *testing.T) {
	const row = "| OpenSSH_9.9p1 | rocky-10 | image | package | yes |\n"
	for _, tc := range []struct{ name, readme string }{
		{"no version", "# nothing\n"},
		{"a row with 4 cells", "| OpenSSH_9.9p1 | rocky-10 | image | yes |\n"},
		{"a hashalg cell that is not yes or no", "| OpenSSH_9.9p1 | rocky-10 | image | package | maybe |\n"},
		{"the same version twice", row + row},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseVersions([]byte(tc.readme)); err == nil {
				t.Error("ParseVersions accepted it")
			}
		})
	}
	got, err := ParseVersions([]byte("| OpenSSH | Service |\n| --- | --- |\n" + row))
	if err != nil || len(got) != 1 || got[0] != (Version{ID: "OpenSSH_9.9p1", Service: "rocky-10", HashAlg: true}) {
		t.Errorf("ParseVersions: got %v, %v", got, err)
	}
}

func TestOpenSSHIDReadsTheFirstFieldOfTheVersionLine(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"a distribution build", "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.7 9 Jun 2026\n", "OpenSSH_10.0p2"},
		{"a build whose id ends in a comma", "OpenSSH_10.3p1, OpenSSL 3.5.9 29 Sep 2026\n", "OpenSSH_10.3p1"},
		{"progress lines of docker compose before it", " Container x Created \nOpenSSH_9.9p1, OpenSSL 3.5.5\n", "OpenSSH_9.9p1"},
		{"a line that has no version", "OpenSSH_unknown, OpenSSL 3.5.5\n", ""},
		{"no line", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := OpenSSHID(tc.text)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("OpenSSHID: got %q, %v, want %q", got, ok, tc.want)
			}
		})
	}
}
