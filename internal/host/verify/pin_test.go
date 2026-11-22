package verify

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadCoordinatorPinBelievesOnlyAFileThatRootAloneWrites(t *testing.T) {
	pin := "sha256:" + strings.Repeat("a", 64)
	good := `{"url":"https://coordinator.example.test:8443","pin":"` + pin + `"}`
	for _, tc := range []struct {
		name    string
		content string
		mode    os.FileMode
		want    error
	}{
		{name: "a pin that root alone can replace", content: good, mode: 0o644},
		{name: "no file", want: fs.ErrNotExist},
		{name: "a file that its group can write", content: good, mode: 0o664, want: ErrCoordinatorPin},
		{name: "a field that the file has no use for", content: `{"url":"https://coordinator.example.test","pin":"` + pin + `","extra":1}`, mode: 0o644, want: ErrCoordinatorPin},
		{name: "a second document after the first", content: good + good, mode: 0o644, want: ErrCoordinatorPin},
		{name: "a file over the cap", content: good + strings.Repeat(" ", maxPinFile), mode: 0o644, want: ErrCoordinatorPin},
		{name: "a pin that is not a pin", content: `{"url":"https://coordinator.example.test","pin":"sha256:abc"}`, mode: 0o644, want: ErrCoordinatorPin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "coordinator.json")
			if tc.content != "" {
				if err := os.WriteFile(path, []byte(tc.content), tc.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, tc.mode); err != nil { // the umask must not decide it
					t.Fatal(err)
				}
			}
			s, err := ReadCoordinatorPin(path)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if err == nil && (s.URL() != "https://coordinator.example.test:8443" || s.Pin().String() != pin) {
				t.Errorf("service %s %s is not the file's", s.URL(), s.Pin())
			}
		})
	}
}
