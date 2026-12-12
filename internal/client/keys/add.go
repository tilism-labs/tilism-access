package keys

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/pkg/names"
)

var errPublished = errors.New("a policy is published, and from now on a new key waits for your next publish. Add it with tlmaccess key add, and run tlmaccess publish")

// Add stages the key called label for the next publish, and nothing is signed or published. It refuses while a signed
// policy waits, for the coordination service or for more of the head's admin keys.
func (a Admin) Add(ctx context.Context, label, pubFile string) error {
	a.command = "tlmaccess key add"
	if err := a.checkLabel(label); err != nil {
		return err
	}
	return a.lockedKeyChange(func(p localstate.Paths, s *State) error {
		if s.find(label) != nil {
			return fmt.Errorf("an admin key is already called %q. Pick another name, or run tlmaccess key list to see your keys", label)
		}
		k, err := a.stagedKey(ctx, p.Owner, label, pubFile)
		if err != nil {
			return err
		}
		k.Staged = s.Published
		switch err := s.add(k); {
		case errors.Is(err, errKeyHeld):
			return errors.New("that key is already one of yours, as an admin key under another name or as this device's read key, and a policy holds each key once. Run tlmaccess key list to see your keys")
		case err != nil:
			return err
		}
		if err := Saved(a.Err, Save(p.Owner, *s)); err != nil {
			return err
		}
		a.say(a.Out, "Key %s is saved on this device and waits for your next publish.\n", label)
		return nil
	})
}

func (a Admin) stagedKey(ctx context.Context, dir, label, pubFile string) (Key, error) {
	if pubFile != "" {
		return deviceKey(label, pubFile)
	}
	if !a.Terminal {
		return Key{}, a.errNoTerminal()
	}
	in := bufio.NewReader(a.In)
	kind, err := a.askSignerKind(in, keyMenu)
	if err != nil {
		return Key{}, err
	}
	return a.newKey(ctx, in, dir, label, kind)
}

// deviceKey is the public key in file as another owner device's key, and the file must hold exactly 1 public key line
// of a type of [names.DeviceKey]. It does not refuse a key this device already has, [State.holds] does.
func deviceKey(label, file string) (Key, error) {
	pub, err := ReadKeyLine(file)
	if err != nil {
		return Key{}, err
	}
	if !names.DeviceKey.Allows(pub) {
		return Key{}, fmt.Errorf("%s holds a %s key, and --pub takes one of %s. A device with a software key enrols itself, where its own key step checks that the key is encrypted: run tlmaccess init owner on it, or run tlmaccess device add LABEL on one of your devices and give the new device its token",
			file, pub.Type(), strings.Join(names.DeviceKey.Types(), ", "))
	}
	return Key{Label: label, Pub: keyLine(pub), Storage: kindDevice, Kind: kindDevice}, nil
}

// ReadKeyLine is the 1 public key in file, which must hold exactly 1 public key line that a policy can hold. A longer
// file is refused for its length and never read whole.
func ReadKeyLine(file string) (ssh.PublicKey, error) {
	f, err := os.Open(file) //nolint:gosec // G304: the file the person named on the command line
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	defer func() { _ = f.Close() }()
	// A byte more than a key line may have, so that a longer file is refused for its length and not read whole.
	raw, err := io.ReadAll(io.LimitReader(f, names.MaxKeyLine+2))
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	return parseKeyLine(raw, file)
}

func parseKeyLine(raw []byte, file string) (ssh.PublicKey, error) {
	pub, err := names.KeyLine(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s does not hold 1 public key that a policy can hold: %w", file, err)
	}
	return pub, nil
}
