// Package secretstoretest is the fake store of the tests that hold a sealed key, so that none of them talks to a real keyring
// or to systemd-creds, and none writes a plain key to a file.
package secretstoretest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
)

// Fake is a [secretstore.Finder] and a [secretstore.Store] in 1. It seals a key with AES-GCM under a random key that lives
// only in the Fake, so a blob it makes is never a plain key and only this Fake opens it.
type Fake struct {
	// DetectErr is what Detect answers instead of the Fake. Set it to [secretstore.ErrNoStore] for a device with no store.
	DetectErr error
	// SealErr and OpenErr fail Seal and Open. An Open that fails is still counted. ForgetErr fails Forget, which then
	// records nothing.
	SealErr, OpenErr, ForgetErr error
	Others                      map[string]secretstore.Store

	name string
	aead cipher.AEAD

	mu        sync.Mutex
	opens     int
	plain     []byte
	forgotten []string
}

var _ secretstore.Forgetter = (*Fake)(nil)

func New(t testing.TB, name string) *Fake {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &Fake{name: name, aead: aead}
}

func (f *Fake) Name() string { return f.name }

func (f *Fake) Detect(context.Context) (secretstore.Store, error) {
	if f.DetectErr != nil {
		return nil, f.DetectErr
	}
	return f, nil
}

// ByName answers the Fake for its own name and an entry of Others for any other, and refuses a name that is neither.
func (f *Fake) ByName(name string) (secretstore.Store, error) {
	switch s, ok := f.Others[name]; {
	case name == f.name:
		return f, nil
	case ok:
		return s, nil
	}
	return nil, fmt.Errorf("secretstoretest: %q is not the name of a store", name)
}

// Seal remembers key, the plain key that [Fake.Plain] hands back, and returns it encrypted.
func (f *Fake) Seal(_ context.Context, key []byte) ([]byte, error) {
	if f.SealErr != nil {
		return nil, f.SealErr
	}
	f.mu.Lock()
	f.plain = append([]byte(nil), key...)
	f.mu.Unlock()
	nonce := make([]byte, f.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return f.aead.Seal(nonce, nonce, key, nil), nil
}

func (f *Fake) Open(_ context.Context, sealed []byte) ([]byte, error) {
	f.mu.Lock()
	f.opens++
	f.mu.Unlock()
	if f.OpenErr != nil {
		return nil, f.OpenErr
	}
	n := f.aead.NonceSize()
	if len(sealed) < n {
		return nil, fmt.Errorf("secretstoretest: %s did not seal this blob", f.name)
	}
	key, err := f.aead.Open(nil, sealed[:n], sealed[n:], nil)
	if err != nil {
		return nil, fmt.Errorf("secretstoretest: %s did not seal this blob", f.name)
	}
	return key, nil
}

// Forget records the SHA256 fingerprint of pub ([Fake.Forgotten]), or answers ForgetErr. Blobs that the Fake sealed for pub
// still open, because the Fake keeps no item of its own.
func (f *Fake) Forget(_ context.Context, pub ssh.PublicKey) error {
	if f.ForgetErr != nil {
		return f.ForgetErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgotten = append(f.forgotten, ssh.FingerprintSHA256(pub))
	return nil
}

func (f *Fake) Forgotten() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.forgotten)
}

func (f *Fake) Opens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opens
}

// Plain is the plain key that the last Seal took, for a test that checks what no output may hold. It is nil before any
// Seal.
func (f *Fake) Plain() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.plain
}
