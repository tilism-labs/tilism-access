package keys

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// helperReadKeyStore is what state.json records for a read key that a signer helper holds; no [secretstore.Store] or
// sealed file belongs to it. It is a persisted value that never changes.
const helperReadKeyStore = "helper"

// errReadKeyHeldByHelper is what [Admin.readKeyStore] answers for a read key that a helper holds, so that a caller that
// does not handle the helper fails closed.
var errReadKeyHeldByHelper = errors.New("keys: this device's read key is held by its signer helper, and no store seals it")

// ReadHelper is a signer helper that holds a device's read key, pinned by [Admin.PinReadHelper] to the key it answered. Its
// zero value holds nothing, and [State.SetReadHelper] must not be given one.
type ReadHelper struct {
	pub    ssh.PublicKey
	config signer.Config
}

func (h ReadHelper) Pub() ssh.PublicKey { return h.pub }

// PinReadHelper turns cmd into an exec config without presence, runs the helper's `pub` once, and pins the key that it
// answers. A helper whose `pub` fails makes an error and no [ReadHelper].
func (a Admin) PinReadHelper(ctx context.Context, cmd string) (ReadHelper, error) {
	cfg, err := a.execConfig(cmd)
	if err != nil {
		return ReadHelper{}, err
	}
	cfg.Presence = false
	g, err := a.load(ctx, cfg, nil)
	if err != nil {
		return ReadHelper{}, fmt.Errorf("the read key's signer helper: %w", err)
	}
	pub := g.PublicKey()
	if cfg.Pub, err = signer.Pin(pub); err != nil {
		return ReadHelper{}, fmt.Errorf("the read key must be an ECDSA P-256 key, which is what a helper holds: %w", err)
	}
	return ReadHelper{pub: pub, config: cfg}, nil
}

// SetReadHelper records h as the device's read key, the only way to write the 3 fields that say so. The caller saves.
func (s *State) SetReadHelper(h ReadHelper) {
	s.ReadKey, s.ReadKeyStore, s.ReadKeySigner = keyLine(h.pub), helperReadKeyStore, &h.config
}

// helperReadKey signs through the helper that the state pins. A helper that answers another key than the pinned one is
// [signer.ErrPinMismatch] before anything is signed, and its tokens go through [appTokens], so it signs only in a read
// key's namespaces.
func (a Admin) helperReadKey(ctx context.Context, s State) (*ReadKey, error) {
	return a.heldReadKey(ctx, s, *s.ReadKeySigner, "the read key's signer helper")
}

// validateReadHelper requires a read key helper to be a pinned exec helper with no presence whose program [Admin.execConfig]
// resolved to an absolute path. The absolute path keeps an options-only config (`--key read`) out of this slot, and the pin
// keeps [signer.Load] from taking whatever key the helper answers.
func (s State) validateReadHelper() error {
	c := s.ReadKeySigner
	switch {
	case s.ReadKeyStore == helperReadKeyStore && c == nil:
		return errors.New("it records a helper as the holder of the read key, and no read key signer")
	case s.ReadKeyStore != helperReadKeyStore && c != nil:
		return fmt.Errorf("it records a read key signer, and the store of the read key is %q and not a helper", s.ReadKeyStore)
	case c == nil:
		return nil
	case c.Kind != signer.KindExec:
		return fmt.Errorf("its read key signer is of kind %q, and a helper is %q", c.Kind, signer.KindExec)
	case len(c.Cmd) == 0 || !filepath.IsAbs(c.Cmd[0]):
		return errors.New("its read key signer does not start with the path of a program")
	case c.Pub == "":
		return errors.New("its read key signer pins no key")
	case c.Presence:
		return errors.New("its read key signer asks for presence, which a device read key never does")
	case s.ReadKey == "":
		return errors.New("it records a helper as the holder of the read key, and no read key")
	case !readKeyIsPinned(s.ReadKey, c.Pub):
		return errors.New("its read key is not the key that its read key signer pins")
	}
	return nil
}

func readKeyIsPinned(line, pin string) bool {
	pub, err := names.KeyLine(line)
	if err != nil {
		return false
	}
	got, err := signer.Pin(pub)
	return err == nil && got == pin
}
