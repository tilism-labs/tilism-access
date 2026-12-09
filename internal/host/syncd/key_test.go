//go:build unix

package syncd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

func pemOf(t *testing.T, key any) []byte {
	t.Helper()
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

// Sync keeps the key it has because apply's report binds it, and refuses a key of another type rather than replace it.
func TestSyncKeepsItsKeyAndMakesKeyPubFromIt(t *testing.T) {
	kept, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("syncd test key"))
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		key    []byte
		pub    string
		want   *ecdsa.PrivateKey
		reused bool
		err    error
	}{
		{"a key and a key.pub of another key", pemOf(t, kept), testKeyLine + "\n", kept, true, nil},
		{"no key yet", nil, "", nil, false, nil},
		{"a P-256 key", pemOf(t, ec), "", nil, false, ErrKey},
		{"an ed25519 key", pemOf(t, ed25519.NewKeyFromSeed(seed[:])), "", nil, false, ErrKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			for name, b := range map[string][]byte{spool.SyncKeyName: c.key, spool.FetcherKeyName: []byte(c.pub)} {
				if len(b) > 0 {
					if err := os.WriteFile(f.path("sync", name), b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			side, err := spool.OpenSync(f.base, f.l)
			if err != nil {
				t.Fatal(err)
			}
			defer side.Close()
			key, err := loadKey(side)
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("loadKey gave %v, want %v", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.reused && !key.Equal(c.want) {
				t.Error("sync made a new key and did not keep the one it had")
			}
			pub, err := ssh.NewPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(f.path("sync", spool.FetcherKeyName)); err != nil || string(got) != string(ssh.MarshalAuthorizedKey(pub)) {
				t.Errorf("key.pub is %q, %v; want the public half of sync/key", got, err)
			}
			fi, err := os.Stat(f.path("sync", spool.SyncKeyName))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("sync/key has mode %v, want 0600", fi.Mode().Perm())
			}
		})
	}
}
