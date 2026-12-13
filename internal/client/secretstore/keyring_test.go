package secretstore

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// keyringTestEnv turns on the tests that talk to a real Secret Service, which are the only tests of dbus.go's wire
// shapes, its peer check and its prompt handling.
const keyringTestEnv = "TLMACCESS_KEYRING_TEST"

func TestSecretServiceSealsAndOpensAKeyInARealKeyring(t *testing.T) {
	if os.Getenv(keyringTestEnv) != "1" {
		t.Skip("needs " + keyringTestEnv + "=1 and a session bus with an unlocked gnome-keyring")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := newSecretService(os.Getenv, testMax)

	if err := s.probe(ctx); err != nil {
		t.Fatalf("the probe's round trip in 1 session failed: %v", err)
	}

	key, err := throwawayKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	pub, err := publicKeyOf(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal(ctx, key)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	t.Cleanup(func() {
		api, err := s.connect(context.Background())
		if err != nil {
			t.Errorf("connect to delete the test item: %v", err)
			return
		}
		defer api.Close()
		if err := s.forget(context.Background(), api, ssh.FingerprintSHA256(pub)); err != nil {
			t.Errorf("delete the test item: %v", err)
		}
	})
	if bytes.Contains(sealed, key) {
		t.Fatal("the sealed blob holds the key in the clear")
	}
	opened, err := s.Open(ctx, sealed)
	if err != nil {
		t.Fatalf("open in a second session: %v", err)
	}
	defer clear(opened)
	// The bytes differ even for the same key, because ssh.MarshalPrivateKey writes fresh random check ints, so the test
	// compares the public halves.
	got, err := publicKeyOf(opened)
	if err != nil {
		t.Fatalf("read the opened key: %v", err)
	}
	if ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(pub) {
		t.Fatal("the opened key is another key")
	}
	if _, err := s.Seal(ctx, key); err == nil {
		t.Fatal("a second seal of a key that already has an item was accepted")
	}
}
