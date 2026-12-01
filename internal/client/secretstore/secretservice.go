package secretstore

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/crypto/ssh"
)

const (
	keyringApplication = "tilism-access"
	itemLabel          = "tilism access key"
	passphraseLen      = 32
	promptTimeout      = 2 * time.Minute
	defaultAlias       = "default"
)

// noObject is the object path that the Secret Service uses for nothing: a prompt that is not needed, and an alias that
// names no collection.
const noObject = dbus.ObjectPath("/")

// secretAPI is the calls that the store makes on the Secret Service, over 1 session on 1 bus connection. Every call has
// a deadline of its own, except Prompt, which waits as long as its context lets it.
type secretAPI interface {
	ReadAlias(ctx context.Context, name string) (dbus.ObjectPath, error)
	SearchItems(ctx context.Context, attrs map[string]string) (unlocked, locked []dbus.ObjectPath, err error)
	// Unlock asks for items to be unlocked. It returns the prompt that must complete first, or [noObject].
	Unlock(ctx context.Context, items []dbus.ObjectPath) (prompt dbus.ObjectPath, err error)
	// CreateItem adds an item to collection. With replace false it adds a second item that has the same attributes
	// as an existing one. It returns the prompt that must complete first, or [noObject].
	CreateItem(ctx context.Context, collection dbus.ObjectPath, label string, attrs map[string]string, secret []byte, replace bool) (item, prompt dbus.ObjectPath, err error)
	// GetSecret is the secret of item. The caller clears it.
	GetSecret(ctx context.Context, item dbus.ObjectPath) ([]byte, error)
	// Delete removes item. It returns the prompt that must complete first, or [noObject].
	Delete(ctx context.Context, item dbus.ObjectPath) (prompt dbus.ObjectPath, err error)
	// Prompt shows prompt and waits for its Completed signal or for ctx, and reports whether the person dismissed it.
	// When ctx ends first, the prompt is dismissed and the error is ctx's.
	Prompt(ctx context.Context, prompt dbus.ObjectPath) (dismissed bool, err error)
	Close()
}

// secretService seals a key by encrypting it under a random 32-byte passphrase and keeping only that passphrase in the
// user's keyring. So the keyring never sees the key and the file alone opens nothing.
type secretService struct {
	// connect opens the session, or returns [errAbsent] when no keyring owns the Secret Service's name.
	connect func(ctx context.Context) (secretAPI, error)
	// max caps a sealed blob and an opened key.
	max        int
	promptWait time.Duration
}

func newSecretService(getenv func(string) string, limit int) secretService {
	return secretService{
		connect:    func(ctx context.Context) (secretAPI, error) { return connectBus(ctx, getenv) },
		max:        limit,
		promptWait: promptTimeout,
	}
}

func (secretService) Name() string { return nameSecretService }

func attributes(fingerprint string) map[string]string {
	return map[string]string{"application": keyringApplication, "id": fingerprint}
}

func (s secretService) Seal(ctx context.Context, key []byte) ([]byte, error) {
	api, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer api.Close()
	return s.seal(ctx, api, key)
}

func (s secretService) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	api, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer api.Close()
	return s.open(ctx, api, sealed)
}

var _ Forgetter = secretService{}

func (s secretService) Forget(ctx context.Context, pub ssh.PublicKey) error {
	api, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer api.Close()
	return s.forget(ctx, api, ssh.FingerprintSHA256(pub))
}

// probe seals and opens a throwaway key over 1 session and deletes its item, so that a run leaves nothing in the keyring.
func (s secretService) probe(ctx context.Context) error {
	api, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer api.Close()
	key, err := throwawayKey()
	if err != nil {
		return err
	}
	defer clear(key)
	pub, err := publicKeyOf(key)
	if err != nil {
		return err
	}
	roundTripErr := roundTrip(ctx, key,
		func(ctx context.Context, key []byte) ([]byte, error) { return s.seal(ctx, api, key) },
		func(ctx context.Context, sealed []byte) ([]byte, error) { return s.open(ctx, api, sealed) })
	return errors.Join(roundTripErr, s.forget(ctx, api, ssh.FingerprintSHA256(pub)))
}

// seal refuses a key that already has an item, locked or not, because CreateItem with replace false would add a second
// item that could not be told from the first. The blob is made before the item, so that a failure to encrypt leaves
// nothing in the keyring.
func (s secretService) seal(ctx context.Context, api secretAPI, key []byte) ([]byte, error) {
	if err := checkSize("key", key, s.max); err != nil {
		return nil, err
	}
	pub, err := publicKeyOf(key)
	if err != nil {
		return nil, err
	}
	fingerprint := ssh.FingerprintSHA256(pub)
	collection, err := api.ReadAlias(ctx, defaultAlias)
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading the default collection: %w", err)
	case collection == noObject:
		return nil, errors.New("the keyring has no default collection")
	}
	unlocked, locked, err := api.SearchItems(ctx, attributes(fingerprint))
	switch {
	case err != nil:
		return nil, fmt.Errorf("searching the keyring: %w", err)
	case len(unlocked)+len(locked) > 0:
		return nil, fmt.Errorf("the keyring already holds an item for the key %s", fingerprint)
	}
	passphrase, err := randomPassphrase()
	if err != nil {
		return nil, err
	}
	defer clear(passphrase)
	sealed, err := EncryptKey(key, passphrase)
	if err != nil {
		return nil, err
	}
	if err := checkSize("sealed key", sealed, s.max); err != nil {
		return nil, err
	}
	_, prompt, err := api.CreateItem(ctx, collection, itemLabel+" "+fingerprint, attributes(fingerprint), passphrase, false)
	if err != nil {
		return nil, fmt.Errorf("storing the passphrase in the keyring: %w", err)
	}
	if err := s.complete(ctx, api, prompt); err != nil {
		return nil, fmt.Errorf("storing the passphrase in the keyring: %w", err)
	}
	return sealed, nil
}

// open decrypts sealed with the passphrase of its item. It requires exactly 1 item for the key's fingerprint across the
// unlocked and the locked ones, and a passphrase of exactly 32 bytes.
func (s secretService) open(ctx context.Context, api secretAPI, sealed []byte) ([]byte, error) {
	if err := checkSize("sealed key", sealed, s.max); err != nil {
		return nil, err
	}
	pub, err := encryptedPublicKeyOf(sealed)
	if err != nil {
		return nil, err
	}
	unlocked, locked, err := api.SearchItems(ctx, attributes(ssh.FingerprintSHA256(pub)))
	if err != nil {
		return nil, fmt.Errorf("searching the keyring: %w", err)
	}
	items := slices.Concat(unlocked, locked)
	if len(items) != 1 {
		return nil, fmt.Errorf("the keyring holds %d items for the key, not 1", len(items))
	}
	item := items[0]
	if len(locked) > 0 {
		if err := s.unlock(ctx, api, item); err != nil {
			return nil, err
		}
	}
	passphrase, err := api.GetSecret(ctx, item)
	if err != nil {
		return nil, fmt.Errorf("reading the passphrase from the keyring: %w", err)
	}
	defer clear(passphrase)
	if len(passphrase) != passphraseLen {
		return nil, fmt.Errorf("the keyring's passphrase is %d bytes, not %d", len(passphrase), passphraseLen)
	}
	key, err := DecryptKey(sealed, passphrase)
	if err != nil {
		return nil, err
	}
	if err := checkSize("key", key, s.max); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// unlock has the keyring unlock item, which may ask the person. It does not check the outcome, because the keyring
// refuses to give the secret of an item that is still locked.
func (s secretService) unlock(ctx context.Context, api secretAPI, item dbus.ObjectPath) error {
	prompt, err := api.Unlock(ctx, []dbus.ObjectPath{item})
	if err == nil {
		err = s.complete(ctx, api, prompt)
	}
	if err != nil {
		return fmt.Errorf("unlocking the keyring: %w", err)
	}
	return nil
}

func (s secretService) forget(ctx context.Context, api secretAPI, fingerprint string) error {
	unlocked, locked, err := api.SearchItems(ctx, attributes(fingerprint))
	if err != nil {
		return fmt.Errorf("searching the keyring: %w", err)
	}
	for _, item := range slices.Concat(unlocked, locked) {
		prompt, err := api.Delete(ctx, item)
		if err == nil {
			err = s.complete(ctx, api, prompt)
		}
		if err != nil {
			return fmt.Errorf("deleting the keyring's item of the key %s: %w", fingerprint, err)
		}
	}
	return nil
}

var errDismissed = errors.New("the prompt was dismissed")

// complete waits for prompt, which is noObject when the call needed none, for at most s.promptWait. A dismissed prompt and
// one that outlasts the wait are errors.
func (s secretService) complete(ctx context.Context, api secretAPI, prompt dbus.ObjectPath) error {
	if prompt == noObject {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.promptWait)
	defer cancel()
	dismissed, err := api.Prompt(ctx, prompt)
	switch {
	case err != nil:
		return fmt.Errorf("the keyring's prompt: %w", err)
	case dismissed:
		return errDismissed
	}
	return nil
}

func randomPassphrase() ([]byte, error) {
	b := make([]byte, passphraseLen)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("making a passphrase: %w", err)
	}
	return b, nil
}
