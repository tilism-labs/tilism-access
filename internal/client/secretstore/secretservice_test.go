package secretstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/crypto/ssh"
)

const (
	testMax    = 16 << 10
	testPrompt = dbus.ObjectPath("/org/freedesktop/secrets/prompt/p1")
)

type fakeAPI struct {
	items         map[dbus.ObjectPath]*fakeItem
	createErr     error
	dismiss, hang bool
}

type fakeItem struct {
	attrs  map[string]string
	secret []byte
	locked bool
}

func newFakeAPI() *fakeAPI { return &fakeAPI{items: map[dbus.ObjectPath]*fakeItem{}} }

func (f *fakeAPI) add(attrs map[string]string, secret []byte, locked bool) dbus.ObjectPath {
	path := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/secrets/collection/default/%d", len(f.items)+1))
	f.items[path] = &fakeItem{attrs: maps.Clone(attrs), secret: secret, locked: locked}
	return path
}

func (f *fakeAPI) only(t *testing.T) *fakeItem {
	t.Helper()
	items := slices.Collect(maps.Values(f.items))
	if len(items) != 1 {
		t.Fatalf("the keyring holds %d items, want 1", len(items))
	}
	return items[0]
}

func (f *fakeAPI) service() secretService {
	return secretService{
		connect:    func(context.Context) (secretAPI, error) { return f, nil },
		max:        testMax,
		promptWait: time.Minute,
	}
}

func (f *fakeAPI) ReadAlias(_ context.Context, name string) (dbus.ObjectPath, error) {
	if name != defaultAlias {
		return noObject, nil
	}
	return "/org/freedesktop/secrets/collection/default", nil
}

func (f *fakeAPI) SearchItems(_ context.Context, attrs map[string]string) (unlocked, locked []dbus.ObjectPath, err error) {
	for path, it := range f.items {
		switch {
		case !maps.Equal(it.attrs, attrs):
		case it.locked:
			locked = append(locked, path)
		default:
			unlocked = append(unlocked, path)
		}
	}
	return unlocked, locked, nil
}

func (f *fakeAPI) Unlock(context.Context, []dbus.ObjectPath) (dbus.ObjectPath, error) {
	return testPrompt, nil
}

func (f *fakeAPI) CreateItem(_ context.Context, _ dbus.ObjectPath, _ string, attrs map[string]string, secret []byte, replace bool) (item, prompt dbus.ObjectPath, err error) {
	if f.createErr != nil {
		return noObject, noObject, f.createErr
	}
	if replace {
		for path, it := range f.items {
			if maps.Equal(it.attrs, attrs) {
				delete(f.items, path)
			}
		}
	}
	return f.add(attrs, append([]byte(nil), secret...), false), noObject, nil
}

func (f *fakeAPI) GetSecret(_ context.Context, item dbus.ObjectPath) ([]byte, error) {
	it, ok := f.items[item]
	if !ok {
		return nil, errors.New("no such item")
	}
	return append([]byte(nil), it.secret...), nil
}

func (f *fakeAPI) Delete(_ context.Context, item dbus.ObjectPath) (dbus.ObjectPath, error) {
	delete(f.items, item)
	return noObject, nil
}

func (f *fakeAPI) Prompt(ctx context.Context, _ dbus.ObjectPath) (bool, error) {
	if f.hang {
		<-ctx.Done()
		return false, ctx.Err()
	}
	if f.dismiss {
		return true, nil
	}
	for _, it := range f.items {
		it.locked = false
	}
	return false, nil
}

func (f *fakeAPI) Close() {}

func newKey(t *testing.T) []byte {
	t.Helper()
	key, err := throwawayKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustSeal(t *testing.T, s Store, key []byte) []byte {
	t.Helper()
	sealed, err := s.Seal(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func fingerprintOf(t *testing.T, key []byte) string {
	t.Helper()
	pub, err := publicKeyOf(key)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

func TestSecretServiceRefusesABusThatIsNotAUnixPath(t *testing.T) {
	for _, addr := range []string{
		"tcp:host=127.0.0.1,port=1",
		"unix:abstract=/tilism-test",
		"unix:path=/a;unix:path=/b",
		"unix:path=rel",
		"unix:path=/a%20b",
	} {
		t.Run(addr, func(t *testing.T) {
			getenv := func(name string) string {
				if name == busAddressVar {
					return addr
				}
				return ""
			}
			_, err := System(getenv, testMax).Detect(t.Context())
			if err == nil || errors.Is(err, ErrNoStore) || !strings.Contains(err.Error(), busAddressVar) {
				t.Fatalf("Detect = %v, want an error that names %s and is not ErrNoStore", err, busAddressVar)
			}
		})
	}
}

type sealedKey struct {
	sealed, passphrase []byte
	attrs              map[string]string
}

var (
	sealedLong  = sync.OnceValue(func() sealedKey { return sealUnder([]byte("0123456789abcdef0123456789abcdef")) })
	sealedShort = sync.OnceValue(func() sealedKey { return sealUnder([]byte("0123456789abcdef")) })
)

func sealUnder(passphrase []byte) sealedKey {
	key, err := throwawayKey()
	if err != nil {
		panic(err)
	}
	sealed, err := EncryptKey(key, passphrase)
	if err != nil {
		panic(err)
	}
	pub, err := publicKeyOf(key)
	if err != nil {
		panic(err)
	}
	return sealedKey{sealed, passphrase, attributes(ssh.FingerprintSHA256(pub))}
}

func TestSecretServiceOpenRefusesWhatIsNotExactlyOneItem(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(f *fakeAPI) []byte
	}{
		{"2 items with the key's attributes", func(f *fakeAPI) []byte {
			k := sealedLong()
			f.add(k.attrs, k.passphrase, false)
			f.add(k.attrs, k.passphrase, false)
			return k.sealed
		}},
		{"a secret of 16 bytes that does decrypt the blob", func(f *fakeAPI) []byte {
			// A secret of 0 bytes would not do, because no blob decrypts under an empty passphrase, so the length check
			// would never be what refuses it.
			k := sealedShort()
			f.add(k.attrs, k.passphrase, false)
			return k.sealed
		}},
		{"an unlock prompt that the person dismissed", func(f *fakeAPI) []byte {
			k := sealedLong()
			f.add(k.attrs, k.passphrase, true)
			f.dismiss = true
			return k.sealed
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI()
			out, err := f.service().Open(t.Context(), tc.arrange(f))
			if err == nil || out != nil {
				t.Errorf("Open gave %d bytes and %v, want an error and no bytes", len(out), err)
			}
		})
	}
}

func TestSecretServiceSealRefusesAKeyThatHasAnItem(t *testing.T) {
	f := newFakeAPI()
	s, key := f.service(), newKey(t)
	mustSeal(t, s, key)
	item := f.only(t)
	before := append([]byte(nil), item.secret...)
	if _, err := s.Seal(t.Context(), key); err == nil {
		t.Error("the second Seal of the same key succeeded")
	}
	if f.only(t) != item || !bytes.Equal(item.secret, before) {
		t.Error("the second Seal changed the keyring")
	}
}

func TestSecretServiceForgetDeletesOnlyTheItemsOfItsKey(t *testing.T) {
	f := newFakeAPI()
	gone, kept := newKey(t), newKey(t)
	f.add(attributes(fingerprintOf(t, gone)), []byte("unlocked"), false)
	f.add(attributes(fingerprintOf(t, gone)), []byte("locked"), true)
	f.add(attributes(fingerprintOf(t, kept)), []byte("another key's"), false)
	pub, err := publicKeyOf(gone)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service().Forget(t.Context(), pub); err != nil {
		t.Fatal(err)
	}
	if got := f.only(t).attrs["id"]; got != fingerprintOf(t, kept) {
		t.Errorf("the item left is of %s, want the other key's %s", got, fingerprintOf(t, kept))
	}
}

func TestSecretServiceGivesUpOnAPromptThatNeverCompletes(t *testing.T) {
	f := newFakeAPI()
	k := sealedLong()
	f.add(k.attrs, k.passphrase, true)
	f.hang = true
	s := f.service()
	s.promptWait = 20 * time.Millisecond
	// The caller's own deadline is longer than the check below, so that a missing wait limit is a failure and not a hang.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := s.Open(ctx, k.sealed); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Errorf("Open = %v after %s, want a deadline error within 1s", err, time.Since(start))
	}
}
