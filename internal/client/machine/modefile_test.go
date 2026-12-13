package machine

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadRefusesAModeFileItCannotUse(t *testing.T) {
	tests := []struct {
		name string
		file string
		want error
	}{
		{"it can't be read", "", ErrUnreadable},
		{"it is from a newer version", `{"modes":{"owner":"done"},"version":2}`, ErrNewer},
		{"it is from a newer version that adds a field and a mode", `{"extra":true,"modes":{"cloud":"done"},"version":2}`, ErrNewer},
		{"it is not canonical JSON", `{"modes": {"owner":"done"},"version":1}`, ErrInvalid},
		{"its version is 0", `{"modes":{"owner":"done"},"version":0}`, ErrInvalid},
		{"a mode has a name nobody knows", `{"modes":{"root":"done"},"version":1}`, ErrInvalid},
		{"a mode has a state nobody knows", `{"modes":{"owner":"finished"},"version":1}`, ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mode")
			if tc.file == "" {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(path); !errors.Is(err, tc.want) {
				t.Errorf("Read = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestWriteThenReadKeepsTheModesInCanonicalJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tlmaccess", "mode")
	if got, err := Read(path); err != nil || len(got) != 0 {
		t.Fatalf("Read of a missing file = %v, %v; want no modes", got, err)
	}
	want := Stored{Owner: Started, Agent: NotJoined, Server: WaitingForEnrolment}
	if err := Write(path, want); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
	const canonical = `{"modes":{"agent":"not_joined","owner":"started","server":"waiting_for_enrolment"},"version":1}`
	if string(raw) != canonical {
		t.Errorf("the file holds %s, want %s", raw, canonical)
	}
	if got, err := Read(path); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Read = %v, %v; want %v", got, err, want)
	}
}
