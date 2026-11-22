package signer

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/tty/ttytest"
)

func typeWhenAsked(t *testing.T, master *os.File, prompt, answer string) (shown func() string) {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		var seen bytes.Buffer
		buf := make([]byte, 256)
		for !strings.Contains(seen.String(), prompt) {
			n, err := master.Read(buf)
			seen.Write(buf[:n])
			if err != nil {
				done <- seen.String()
				return
			}
		}
		_, _ = master.WriteString(answer + "\n")
		done <- seen.String()
	}()
	// Closing the master ends a read that no prompt ever answers, so that a prompt that went elsewhere fails the test and
	// does not hang it.
	return func() string {
		_ = master.Close()
		return <-done
	}
}

func TestAPassphraseIsAskedOnTheControllingTerminalWhenStdinIsNotOne(t *testing.T) {
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	errNoTerminal := errors.New("no controlling terminal")

	t.Run("stdin is a terminal", func(t *testing.T) {
		master, slave := ttytest.Open(t)
		// The prompt goes to stderr here, so the terminal never shows it and the answer is typed at once.
		shown := typeWhenAsked(t, master, "", "hunter2")
		var stderr bytes.Buffer
		open := func() (*os.File, error) {
			t.Error("opened the controlling terminal with a terminal on stdin")
			return nil, errNoTerminal
		}
		pass, err := promptPassphrase("Passphrase: ", slave, &stderr, open)
		if err != nil || string(pass) != "hunter2" || !strings.Contains(stderr.String(), "Passphrase: ") {
			t.Errorf("promptPassphrase = %q, %v, with stderr %q; want hunter2 and the prompt on stderr", pass, err, stderr.String())
		}
		shown()
	})
	t.Run("stdin is /dev/null and a controlling terminal opens", func(t *testing.T) {
		master, slave := ttytest.Open(t)
		shown := typeWhenAsked(t, master, "Passphrase: ", "hunter2")
		var stderr bytes.Buffer
		open := func() (*os.File, error) { return os.OpenFile(slave.Name(), os.O_RDWR, 0) }
		pass, err := promptPassphrase("Passphrase: ", devNull, &stderr, open)
		if err != nil || string(pass) != "hunter2" || stderr.Len() != 0 {
			t.Errorf("promptPassphrase = %q, %v, with stderr %q; want hunter2 and nothing on stderr", pass, err, stderr.String())
		}
		if out := shown(); !strings.Contains(out, "Passphrase: ") {
			t.Errorf("the terminal showed %q, want the prompt", out)
		}
	})
	t.Run("stdin is /dev/null and there is no controlling terminal", func(t *testing.T) {
		var stderr bytes.Buffer
		open := func() (*os.File, error) { return nil, errNoTerminal }
		pass, err := promptPassphrase("Passphrase: ", devNull, &stderr, open)
		if !errors.Is(err, errNoTerminal) || pass != nil || stderr.Len() != 0 {
			t.Errorf("promptPassphrase = %q, %v, with stderr %q; want the open error, no answer and nothing on stderr", pass, err, stderr.String())
		}
	})
}
