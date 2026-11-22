// Package scantest is the fake ssh of the tests of package scan and of the commands that run it.
package scantest

import (
	"os"
	"path/filepath"
	"testing"
)

// FakeSSH is [FakeSSHAnswering] with a build of ssh that lists no GSSAPIKeyExchange option, as upstream OpenSSH does.
func FakeSSH(t testing.TB, body string) (saved func(name string) string) {
	t.Helper()
	return FakeSSHAnswering(t, ":", body)
}

// FakeSSHAnswering puts a program called ssh first on PATH that saves its arguments, environment and standard input to
// "argv", "env" and "stdin" and runs body; the returned function reads a saved file, "" when ssh did not run. The probe `ssh
// -F /dev/null -G localhost` runs probe instead and saves only "probe".
func FakeSSHAnswering(t testing.TB, probe, body string) (saved func(name string) string) {
	t.Helper()
	bin, log := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\nLOG='" + log + "'\nif [ \"$1\" = -F ] && [ \"$3\" = -G ]; then\nprintf '%s\\n' \"$@\" >\"$LOG/probe\"\n" + probe + "\nexit 0\nfi\n" +
		"printf '%s\\n' \"$@\" >\"$LOG/argv\"\nenv >\"$LOG/env\"\ncat >\"$LOG/stdin\"\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil { //nolint:gosec // G306: a program that the test runs as ssh
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func(name string) string {
		text, err := os.ReadFile(filepath.Join(log, name)) //nolint:gosec // G304: a file that the fake ssh made
		if err != nil {
			return ""
		}
		return string(text)
	}
}
