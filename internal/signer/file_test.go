package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const filePassphrase = "a long passphrase" //nolint:gosec // G101: the test key's own passphrase

// keyBytes is 1 ed25519 key as an unencrypted OpenSSH key file and as one under filePassphrase. It is made once,
// because opening an encrypted key takes over a second under the race detector.
var keyBytes = sync.OnceValues(func() (files [2][]byte, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return files, err
	}
	plain, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return files, err
	}
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(filePassphrase))
	if err != nil {
		return files, err
	}
	return [2][]byte{pem.EncodeToMemory(plain), pem.EncodeToMemory(encrypted)}, nil
})

func keyFiles(t *testing.T) (plain, encrypted string, pub ssh.PublicKey) {
	t.Helper()
	files, err := keyBytes()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	plain, encrypted = filepath.Join(dir, "plain"), filepath.Join(dir, "encrypted")
	for i, path := range []string{plain, encrypted} {
		if err := os.WriteFile(path, files[i], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := ssh.ParsePrivateKey(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return plain, encrypted, s.PublicKey()
}

func askpassProgram(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "askpass")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs
		t.Fatal(err)
	}
	return path
}

func noTerminal(program string) func(context.Context, string) ([]byte, error) {
	getenv := func(k string) string {
		if k == "SSH_ASKPASS" {
			return program
		}
		return ""
	}
	return func(ctx context.Context, prompt string) ([]byte, error) {
		return ReadPassphrase(ctx, prompt, false, getenv)
	}
}

func TestPassphraseIsAskedOnlyWhereTheEnvironmentAllows(t *testing.T) {
	tests := []struct {
		name        string
		interactive bool
		env         map[string]string
		want        passphraseFrom
	}{
		{"a terminal asks there", true, map[string]string{"SSH_ASKPASS": "/bin/askpass"}, fromTerminal},
		{"no terminal and a program asks the program", false, map[string]string{"SSH_ASKPASS": "/bin/askpass"}, fromAskpass},
		{"no terminal and no program asks nowhere", false, nil, fromNowhere},
		{"no terminal and never asks nowhere, program or not", false, map[string]string{"SSH_ASKPASS": "/bin/askpass", "SSH_ASKPASS_REQUIRE": "never"}, fromNowhere},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := passphraseSource(tc.interactive, func(k string) string { return tc.env[k] }); got != tc.want {
				t.Errorf("passphraseSource = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestKeyFileLoadsAndAsksOnlyWhenItIsEncrypted(t *testing.T) {
	plain, encrypted, pub := keyFiles(t)
	tests := []struct {
		name    string
		path    string
		askpass string
		wantErr error
	}{
		{"a plain key loads with no question", plain, "", nil},
		{"an encrypted key opens under the askpass program's answer", encrypted, "echo '" + filePassphrase + "'", nil},
		{"an encrypted key with no terminal and no askpass program fails at once", encrypted, "", ErrNoPassphrase},
		{"an askpass program that fails", encrypted, "echo '" + filePassphrase + "'; exit 1", ErrPassphraseAnswer},
		{"an askpass program that answers nothing", encrypted, "echo", ErrPassphraseAnswer},
		{"an askpass program that answers more than any passphrase", encrypted, "head -c 4096 /dev/zero | tr '\\0' a", ErrPassphraseAnswer},
		{"an askpass program that writes more after its first line", encrypted, "echo '" + filePassphrase + "'; echo more", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program := ""
			if tc.askpass != "" {
				program = askpassProgram(t, tc.askpass)
			}
			var read []byte
			ask := func(ctx context.Context, prompt string) ([]byte, error) {
				pass, err := noTerminal(program)(ctx, prompt)
				read = pass
				return pass, err
			}
			s, err := loadFile(t.Context(), Config{Kind: KindFile, Path: tc.path}, ask)
			switch {
			case !errors.Is(err, tc.wantErr):
				t.Fatalf("loadFile = %v, want %v", err, tc.wantErr)
			case err == nil && !bytes.Equal(s.PublicKey().Marshal(), pub.Marshal()):
				t.Error("the key that loaded is not the key in the file")
			case err != nil && strings.Contains(err.Error(), filePassphrase):
				t.Errorf("the error holds an answer: %v", err)
			case err == nil && !bytes.Equal(read[:cap(read)], make([]byte, cap(read))):
				t.Errorf("the buffer that held the answer still holds %q", read[:cap(read)])
			}
		})
	}
}

func TestAskpassGetsTheKeyPathAndOnlyTheOpenSSHEnvironment(t *testing.T) {
	_, encrypted, _ := keyFiles(t)
	t.Setenv("SSH_SK_HELPER", "/somewhere/a-helper")
	log := filepath.Join(t.TempDir(), "log")
	program := askpassProgram(t, "printf '%s|%s' \"$1\" \"$SSH_SK_HELPER\" > '"+log+"'; exit 1")
	if _, err := loadFile(t.Context(), Config{Kind: KindFile, Path: encrypted}, noTerminal(program)); !errors.Is(err, ErrPassphraseAnswer) {
		t.Fatalf("loadFile = %v, want the program's failure", err)
	}
	if got, want := readFile(t, log), "Enter passphrase for "+encrypted+": |"; got != want {
		t.Errorf("the program was given %q, want %q", got, want)
	}
}

func TestAskpassThatNeverAnswersIsKilledAtItsTimeout(t *testing.T) {
	program := askpassProgram(t, "exec sleep 10")
	start := time.Now()
	_, err := runAskpass(t.Context(), program, "prompt", 100*time.Millisecond)
	if !errors.Is(err, ErrPassphraseAnswer) || time.Since(start) > 5*time.Second {
		t.Errorf("runAskpass = %v after %v, want ErrPassphraseAnswer within 5 s", err, time.Since(start))
	}
}
