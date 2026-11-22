package testvectors

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestStringsHoldsTheRootReuseTexts(t *testing.T) {
	want := map[string]string{
		"reuse-live":        "Works until {until}. A second login on it raises an alarm.",
		"reuse-unavailable": "Works until {until}. Reuse detection is unavailable on {host}, so a second login on it may not raise an alarm.",
		"reuse-unchecked":   "Works until {until}. Whether a second login on it raises an alarm could not be checked.",
	}
	got, err := Strings()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Errorf("Strings has %d texts; want %d", len(got), len(want))
	}
	for id, text := range want {
		if got[id] != text {
			t.Errorf("text %q = %q; want %q", id, got[id], text)
		}
	}
}

func TestStringsRefusesAManifestItCannotTrust(t *testing.T) {
	for _, row := range []struct {
		name string
		fsys fs.FS
		is   error
	}{
		{"no manifest", fstest.MapFS{}, fs.ErrNotExist},
		{"a field that the schema lacks", manifestOf(`{"strings":[{"id":"a","note":"x","text":"t"}]}`), canon.ErrUnknownField},
		{"an id used twice", manifestOf(`{"strings":[{"id":"a","text":"t"},{"id":"a","text":"u"}]}`), ErrDuplicateID},
		{"a placeholder that is not one of the 2", manifestOf(`{"strings":[{"id":"a","text":"Until {when}."}]}`), ErrPlaceholder},
		{"a brace that is no placeholder", manifestOf(`{"strings":[{"id":"a","text":"{until}}"}]}`), ErrPlaceholder},
		{"an empty id", manifestOf(`{"strings":[{"id":"","text":"t"}]}`), ErrText},
		{"an empty text", manifestOf(`{"strings":[{"id":"a","text":""}]}`), ErrText},
		{"a text with a control character", manifestOf(`{"strings":[{"id":"a","text":"x\ty"}]}`), ErrText},
		{"a text over the limit of the strings manifest", manifestOf(`{"strings":[{"id":"a","text":"` + strings.Repeat("x", 513) + `"}]}`), canon.ErrLimit},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := stringsFS(row.fsys); !errors.Is(err, row.is) {
				t.Errorf("stringsFS error = %v; want %v", err, row.is)
			}
		})
	}
}

func manifestOf(raw string) fs.FS {
	return fstest.MapFS{"strings/manifest.json": {Data: []byte(raw)}}
}
