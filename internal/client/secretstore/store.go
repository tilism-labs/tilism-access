// Package secretstore seals a private key under the user's Secret Service or systemd-creds, and never falls back to a key
// kept in the clear. No secret reaches stdout, stderr, a command line or a child's environment.
package secretstore

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

const (
	nameSecretService = "secret-service"
	nameSystemdCreds  = "systemd-creds"
)

var ErrNoStore = errors.New("secretstore: this device has no Secret Service and no systemd-creds to seal a key under")

// errAbsent is a store that is not there, which [Finder.Detect] passes over. Every other failure of a store is
// returned, because a keyring that is there and broken must not turn into the next store.
var errAbsent = errors.New("the store is not there")

// Store seals and opens a private key. A key, as Seal takes it and Open returns it, is an unencrypted OpenSSH private key
// in PEM form, and the caller clears what Open returns. No error holds a key or a blob.
type Store interface {
	Name() string
	// Seal returns a blob that only Open of the same store, for the same user, turns back into key.
	Seal(ctx context.Context, key []byte) ([]byte, error)
	Open(ctx context.Context, sealed []byte) ([]byte, error)
}

// Forgetter is a [Store] that keeps an item of its own for each key that it seals, apart from the blob, so that removing the item
// leaves no blob of the key that opens.
type Forgetter interface {
	Store
	// Forget removes every item of the key pub, locked or not. A key that has none is no error.
	Forget(ctx context.Context, pub ssh.PublicKey) error
}

type Finder interface {
	// Detect returns the first store that is there and that seals and opens a throwaway key. A store that is absent is
	// passed over, and a store that is there and fails is an error naming it. With no store it is [ErrNoStore].
	Detect(ctx context.Context) (Store, error)
	// ByName returns the store that name names, and does no I/O. It refuses any other name.
	ByName(name string) (Store, error)
}

type candidate interface {
	Store
	// probe returns errAbsent when the store is not there. Otherwise it seals and opens a throwaway key and leaves
	// nothing behind, and any failure is an error.
	probe(ctx context.Context) error
}

// System is the Finder of this machine. getenv reads the session's environment, and max is the 1 cap on a sealed blob and
// on an opened key: a longer one is [localstate.ErrTooLarge].
func System(getenv func(string) string, max int) Finder {
	return finder{[]candidate{newSecretService(getenv, max), newSystemdCreds(max)}}
}

type finder struct{ stores []candidate }

func (f finder) Detect(ctx context.Context) (Store, error) {
	for _, c := range f.stores {
		switch err := c.probe(ctx); {
		case errors.Is(err, errAbsent):
		case err != nil:
			return nil, fmt.Errorf("secretstore: %s: %w", c.Name(), err)
		default:
			return c, nil
		}
	}
	return nil, ErrNoStore
}

func (f finder) ByName(name string) (Store, error) {
	for _, c := range f.stores {
		if c.Name() == name {
			return c, nil
		}
	}
	return nil, fmt.Errorf("secretstore: %s is not the name of a store", canon.Quote([]byte(name)))
}

func roundTrip(ctx context.Context, key []byte, seal, open func(context.Context, []byte) ([]byte, error)) error {
	want, err := publicKeyOf(key)
	if err != nil {
		return err
	}
	sealed, err := seal(ctx, key)
	if err != nil {
		return fmt.Errorf("sealing a throwaway key: %w", err)
	}
	opened, err := open(ctx, sealed)
	if err != nil {
		return fmt.Errorf("opening a throwaway key: %w", err)
	}
	defer clear(opened)
	got, err := publicKeyOf(opened)
	switch {
	case err != nil:
		return fmt.Errorf("reading the throwaway key it gave back: %w", err)
	case ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(want):
		return errors.New("the throwaway key it gave back is another key")
	}
	return nil
}

func checkSize(what string, b []byte, limit int) error {
	switch {
	case len(b) == 0:
		return fmt.Errorf("the %s is empty", what)
	case len(b) > limit:
		return fmt.Errorf("the %s is over %d bytes: %w", what, limit, localstate.ErrTooLarge)
	}
	return nil
}
