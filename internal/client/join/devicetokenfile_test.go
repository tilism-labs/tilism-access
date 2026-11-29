package join

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

func TestReadDeviceTokenFileHoldsFileToItsChecks(t *testing.T) {
	_, text := workedToken(t)
	file := func(t *testing.T, dir, name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, row := range []struct {
		name  string
		setup func(t *testing.T, dir string) (path, content string)
		want  error
	}{
		{"a token and a newline at mode 0600", func(t *testing.T, dir string) (string, string) {
			return file(t, dir, "token", text+"\n", 0o600), ""
		}, nil},
		{"a token with white space at either end at mode 0400", func(t *testing.T, dir string) (string, string) {
			return file(t, dir, "token", " \t"+text+"\r\n\n", 0o400), ""
		}, nil},
		{"a path that is not absolute", func(t *testing.T, dir string) (string, string) {
			file(t, dir, "token", text, 0o600)
			t.Chdir(dir)
			return "token", text
		}, ErrTokenFilePath},
		{"a link to a good file", func(t *testing.T, dir string) (string, string) {
			target := file(t, dir, "target", text, 0o600)
			link := filepath.Join(dir, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link, text
		}, localstate.ErrNotPrivateFile},
		{"a file of mode 0640", func(t *testing.T, dir string) (string, string) {
			return file(t, dir, "token", text, 0o640), text
		}, localstate.ErrNotPrivateFile},
		{"a FIFO", func(t *testing.T, dir string) (string, string) {
			path := filepath.Join(dir, "fifo")
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			return path, ""
		}, localstate.ErrNotPrivateFile},
		{"a file of 1,025 bytes", func(t *testing.T, dir string) (string, string) {
			content := text + strings.Repeat(" ", machine.MaxToken+1-len(text))
			return file(t, dir, "token", content, 0o600), content
		}, ErrTokenFileSize},
		{"an account token", func(t *testing.T, dir string) (string, string) {
			content := strings.Join([]string{tenantID, serviceURL, servicePin}, " ")
			return file(t, dir, "token", content, 0o600), content
		}, ErrMalformedDeviceToken},
		{"a join token", func(t *testing.T, dir string) (string, string) {
			return file(t, dir, "token", workedJoinToken, 0o600), workedJoinToken
		}, ErrMalformedDeviceToken},
	} {
		t.Run(row.name, func(t *testing.T) {
			path, content := row.setup(t, t.TempDir())
			tok, err := ReadDeviceTokenFile(path)
			if row.want == nil {
				defer tok.Forget()
				if enc, encErr := tok.Encode(); err != nil || encErr != nil || enc != text {
					t.Errorf("got %v and %v for a good file, want the worked token (%d bytes)", err, encErr, len(enc))
				}
				return
			}
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			for _, word := range strings.Fields(content) {
				if len(word) >= 8 && strings.Contains(err.Error(), word) {
					t.Errorf("the refusal %q repeats the word %q of the file", err, word)
				}
			}
		})
	}
}
