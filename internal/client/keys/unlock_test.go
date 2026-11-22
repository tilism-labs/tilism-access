package keys

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
)

func TestUnlockReadKey(t *testing.T) {
	priv, pub := newReadKeyPair(t)
	sealed, err := secretstore.EncryptKey(privateKeyFile(t, priv), []byte("the right one"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		answer    string
		noFile    bool
		holder    bool
		keyring   bool
		noStart   bool
		out       string
		err       string
		runs      int
		holderNow bool
	}{
		{name: "asks once and starts the holder", answer: "the right one", out: "read key is unlocked until you log out.", runs: 1, holderNow: true},
		{name: "finds a holder that holds the key and asks nothing", answer: "the right one", holder: true, out: "read key is already unlocked until you log out.", holderNow: true},
		{name: "a keyring's key needs no unlock", answer: "the right one", noFile: true, keyring: true, out: "sealed by fake-store and needs no unlock."},
		{name: "a wrong passphrase", answer: "a wrong one", err: "passphrase is wrong", runs: 1},
		{name: "a missing key file", answer: "the right one", noFile: true, err: "can't be opened"},
		{name: "a holder that does not start after the prompt", answer: "the right one", noStart: true, err: "holder did not start", runs: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program, runs := countingAskpass(t, tc.answer)
			w := newPassphraseWorld(t, program)
			w.admin.Terminal = false
			state := passphraseDevice(pub)
			if tc.keyring {
				state.ReadKeyStore = w.stores.Name()
			}
			state.Keys = []Key{{Label: "mac"}}
			if err := os.MkdirAll(w.paths.Owner, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := Save(w.paths.Owner, state); err != nil {
				t.Fatal(err)
			}
			if !tc.noFile {
				if err := WriteNewKeyFile(filepath.Join(w.paths.Owner, SealedReadKeyFile), sealed); err != nil {
					t.Fatal(err)
				}
			}
			if tc.holder {
				if err := w.admin.StartReadAgent(t.Context(), w.admin.Getenv, w.paths.Owner, pub, privateKeyFile(t, priv)); err != nil {
					t.Fatal(err)
				}
			}
			var given []byte
			if tc.noStart {
				w.admin.StartReadAgent = func(_ context.Context, _ func(string) string, _ string, _ ssh.PublicKey, key []byte) error {
					given = key
					return errors.New("no holder here")
				}
			}
			err := w.admin.UnlockReadKey(t.Context())
			switch {
			case errors.Is(err, ErrReadKeyLocked):
				t.Errorf("UnlockReadKey = %v, and only a key that nothing can ask for is locked", err)
			case (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)):
				t.Errorf("UnlockReadKey = %v, want an error with %q", err, tc.err)
			}
			if got := w.out.String(); (tc.out == "") != (got == "") || !strings.Contains(got, tc.out) {
				t.Errorf("stdout = %q, want %q", got, tc.out)
			}
			if n := runsOf(t, runs); n != tc.runs {
				t.Errorf("the askpass program ran %d times, want %d", n, tc.runs)
			}
			if _, err := readagent.Dial(t.Context(), w.admin.Getenv, w.paths.Owner, pub); (err == nil) != tc.holderNow {
				t.Errorf("a holder answers = %v, want %v (%v)", err == nil, tc.holderNow, err)
			}
			if tc.noStart && (len(given) == 0 || !bytes.Equal(given, make([]byte, len(given)))) {
				t.Errorf("the key that the holder was to get is %d bytes and not zeroed, want it cleared after the failure", len(given))
			}
		})
	}
}
