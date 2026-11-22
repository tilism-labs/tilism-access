package cmdtab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func publicKeyLine(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func TestKeyRequireTakesOneNumber(t *testing.T) {
	for _, args := range [][]string{{"key", "require"}, {"key", "require", "1", "2"}, {"key", "require", "two"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, args); code != ExitUsage || !strings.Contains(errOut.String(), "key require takes 1 number") {
				t.Errorf("%q = %d, stderr %q, want %d and the usage of key require", args, code, errOut.String(), ExitUsage)
			}
		})
	}
}

func TestKeyAddTakesThePublicKeyFileOfItsFlag(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	owner := filepath.Join(dir, "tilism", "owner")
	first := keys.Key{Label: "laptop", Pub: publicKeyLine(t), Storage: "device", Kind: "device"}
	if err := keys.Save(owner, keys.State{Keys: []keys.Key{first}}); err != nil {
		t.Fatal(err)
	}
	phone := publicKeyLine(t)
	file := filepath.Join(t.TempDir(), "phone.pub")
	if err := os.WriteFile(file, []byte(phone+" me@phone.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	if code := Dispatch(t.Context(), Commands(), env, []string{"key", "add", "phone", "--pub", file}); code != ExitDone {
		t.Fatalf("key add exited %d, stderr %q", code, errOut.String())
	}
	s, err := keys.Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Keys) != 2 || s.Keys[1].Label != "phone" || s.Keys[1].Pub != phone || s.Keys[1].Kind != "device" {
		t.Errorf("saved keys = %+v, want laptop and a device key called phone holding %q", s.Keys, phone)
	}
}

func TestKeyUnlockTakesNoArgumentsAndAnUnaskableLockedKeyExits77(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		says string
	}{
		{"an argument", []string{"key", "unlock", "mac"}, ExitUsage, "key unlock takes no arguments"},
		{"no way to ask", []string{"key", "unlock"}, ExitLocked, "tilism key unlock"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "u") //nolint:usetesting // t.TempDir() can pass the limit of a unix socket's path
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			state := keys.State{
				Keys:    []keys.Key{{Label: "mac", Pub: publicKeyLine(t)}},
				ReadKey: publicKeyLine(t), ReadKeyStore: "passphrase",
			}
			if err := keys.Save(filepath.Join(dir, "tilism", "owner"), state); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) || out.Len() != 0 {
				t.Errorf("%q = %d, stdout %q, stderr %q, want %d, no stdout and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.says)
			}
		})
	}
}

func TestKeyListJSONOnAMachineWithNoKeysPrintsTheNotSetUpExample(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	if code := Dispatch(t.Context(), Commands(), env, []string{"key", "list", "--json"}); code != ExitDone {
		t.Fatalf("key list --json exited %d, stderr %q", code, errOut.String())
	}
	examples := jsondoctest.Examples(t, "`tilism key list --json`")
	if len(examples) != 2 {
		t.Fatalf("the key list --json section holds %d json examples, want the full one and the not-set-up one", len(examples))
	}
	if out.String() != examples[1] || errOut.Len() != 0 {
		t.Errorf("key list --json printed %q with stderr %q, want the second example of cmd/tilism/JSON.md, %q, and no stderr", out.String(), errOut.String(), examples[1])
	}
}
