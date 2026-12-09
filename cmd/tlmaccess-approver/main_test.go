package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func runWith(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(t.Context(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCommandLineThatIsWrongExitsTwo(t *testing.T) {
	for _, args := range [][]string{{"--no-such-flag"}, {"apply"}, {}, {"gen"}} {
		if code, _, _ := runWith(t, args...); code != 2 {
			t.Errorf("run(%q) exited %d, want 2", args, code)
		}
	}
}

func TestRunExitsOneWithOneLineWhenTheConfigIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approver.json")
	if err := os.WriteFile(path, []byte(`{"no_such_field": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runWith(t, "--config", path)
	if code != 1 || stdout != "" || strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, name+": ") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 1, nothing and 1 line that starts with the command name", code, stdout, stderr)
	}
}

func TestFailWritesOneLineForAnErrorThatJoinsTwo(t *testing.T) {
	var errOut bytes.Buffer
	if code := fail(&errOut, errors.Join(errors.New("first"), errors.New("second"))); code != 1 || errOut.String() != name+": first second\n" {
		t.Errorf("fail returned %d and wrote %q; want 1 and %q", code, errOut.String(), name+": first second\n")
	}
}

func TestGenMakesAPrivateKeyPrintsItsPublicLineAndKeepsAKeyThatExists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "delegate.key")
	code, stdout, stderr := runWith(t, "gen", path)
	if code != 0 {
		t.Fatalf("gen exited %d: %s", code, stderr)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || key.PublicKey().Type() != ssh.KeyAlgoECDSA384 || strings.TrimSpace(stdout) != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey()))) {
		t.Errorf("mode %04o, type %s, printed %q; want 0600, ecdsa-sha2-nistp384 and the key's own public line", fi.Mode().Perm(), key.PublicKey().Type(), stdout)
	}
	if code, _, _ := runWith(t, "gen", path); code != 1 {
		t.Errorf("a second gen exited %d, want 1", code)
	}
	if again, err := os.ReadFile(path); err != nil || !bytes.Equal(again, raw) { //nolint:gosec // G304: a file that the test made
		t.Errorf("a second gen changed the key file (read error %v)", err)
	}
	if left, err := os.ReadDir(filepath.Dir(path)); err != nil || len(left) != 1 {
		t.Errorf("the key's directory holds %d entries (read error %v); want only the key, with no temporary file left", len(left), err)
	}
}

func TestGenRefusesAKeyFileThatIsNotAnAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code, stdout, stderr := runWith(t, "gen", "delegate.key")
	if left, err := os.ReadDir(dir); code != 1 || stdout != "" || !strings.Contains(stderr, "not an absolute path") || err != nil || len(left) != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q, %d files left (read error %v); want 1, nothing, the refusal and no file", code, stdout, stderr, len(left), err)
	}
}
