package readagent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

func TestLoginSocketPathFitsASocketInTheOwnerDirectory(t *testing.T) {
	long := "/" + strings.Repeat("a", 100)
	for _, tc := range []struct {
		name     string
		owner    string
		want     string
		wantFail string
	}{
		{"an absolute owner directory", "/home/a/owner", "/home/a/owner/run/login.sock", ""},
		{"no absolute directory at all", "owner", "", "absolute"},
		{"a path over the socket limit", long, "", "--state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LoginSocketPath(tc.owner)
			if tc.wantFail != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantFail) {
					t.Fatalf("LoginSocketPath = %q, %v, want an error naming %q", got, err, tc.wantFail)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("LoginSocketPath = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestHoldsGivesTheKeyOfTheHolderAtASocket(t *testing.T) {
	s, _ := newKey(t)
	sock, _ := serveIn(t, s, os.Geteuid(), time.Hour)
	got, err := Holds(t.Context(), sock)
	if err != nil || !bytes.Equal(got.Marshal(), s.PublicKey().Marshal()) {
		t.Errorf("Holds = %v, %v, want the holder's key", got, err)
	}
	if _, err := Holds(t.Context(), filepath.Join(filepath.Dir(sock), "gone")); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Holds with no socket = %v, want %v", err, ErrNotRunning)
	}
}

func TestRetireRemovesOnlyASocketInAPrivateDirectory(t *testing.T) {
	s, _ := newKey(t)
	t.Run("a holder's socket", func(t *testing.T) {
		sock, result := serveIn(t, s, os.Geteuid(), 10*time.Millisecond)
		if _, err := connect(t, sock).List(); err != nil {
			t.Fatal(err)
		}
		if err := Retire(sock); err != nil {
			t.Fatalf("Retire = %v", err)
		}
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("serve returned %v, want a clean stop", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the holder still serves after its socket was retired")
		}
	})
	t.Run("a socket that is not there", func(t *testing.T) {
		if err := Retire(filepath.Join(shortDir(t), "none")); err != nil {
			t.Errorf("Retire = %v, want nil", err)
		}
	})
	for _, tc := range []struct {
		name  string
		place func(t *testing.T, dir, sock string)
		want  error
	}{
		{"a file that is not a socket", func(t *testing.T, _, sock string) {
			if err := os.WriteFile(sock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, ErrNotTheHolder},
		{"a directory that the group may read", func(t *testing.T, dir, sock string) {
			if err := os.WriteFile(sock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // G302: the mode that the refusal is about
				t.Fatal(err)
			}
		}, ErrSocketDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortDir(t)
			sock := filepath.Join(dir, "s")
			tc.place(t, dir, sock)
			if err := Retire(sock); !errors.Is(err, tc.want) {
				t.Errorf("Retire = %v, want %v", err, tc.want)
			}
			if _, err := os.Lstat(sock); err != nil {
				t.Errorf("Retire removed what it must leave: %v", err)
			}
		})
	}
}

func TestStartAtRefusesANilKeyOrACallBeforeAnythingRuns(t *testing.T) {
	s, key := newKey(t)
	call := signer.WithCallbacks(t.Context(), nil, nil)
	for _, r := range []struct {
		name string
		ctx  context.Context
		pub  ssh.PublicKey
		says string
	}{
		{"a nil key", t.Context(), nil, "no key to wait for"},
		{"a call into the app", call, s.PublicKey(), "a call into the app starts no holder"},
	} {
		t.Run(r.name, func(t *testing.T) {
			dir := filepath.Join(shortDir(t), "run")
			err := StartAt(r.ctx, "/nonexistent/tilism", "login-agent", filepath.Join(dir, "login.sock"), r.pub, key)
			if err == nil || !strings.Contains(err.Error(), r.says) {
				t.Fatalf("got %v, want an error with %q", err, r.says)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the socket directory was made: %v", err)
			}
		})
	}
}
