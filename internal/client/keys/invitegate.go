package keys

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrNoSealKey is a device whose own read key has no seal key in its verified head, which makes no invite, because it could
// not approve its own invite. Nothing was signed or sent.
var ErrNoSealKey = errors.New("this device needs a seal key in your policy before it can make an invite, because it opens its own part of the invite with it")

var (
	errSealKeyByPublish = noSealKey("Run tilism publish with policy.yaml as it was published, which adds this device's seal key and nothing else, and then make the invite again")
	errSealKeyByQuorum  = noSealKey("Your policy needs more than 1 of your admin keys to change a read key, so the seal key needs a publish of its own that they sign, which waits on co-signing (access#801)")
	ErrSealKeyInApp     = noSealKey("The tilism app adds this device's seal key, which tilism publish does not. Make the invite in the app")
	errSealKeyByHelper  = noSealKey("This device signs with a signer helper, which must hold its seal key and answer seal-pub, and the helper adds its seal key, which tilism publish does not")
	errSealKeyNoOwnKey  = noSealKey("This device has no admin key of its own that tilism knows the kind of, so tilism makes it no seal key. Make the invite on another owner device")
)

func noSealKey(advice string) error { return fmt.Errorf("%w. %s", ErrNoSealKey, advice) }

func ownReadKey(s State, head policydoc.Doc) (policydoc.ReadKey, bool) {
	for _, r := range head.ReadKeys.All() {
		if names.SameKey(r.Key, s.ReadKey) {
			return r, true
		}
	}
	return policydoc.ReadKey{}, false
}

// GainsSealKey is whether a publish that follows head is to add this device's seal key: head holds the device's read key with
// no seal key, and this CLI holds or makes the seal key. Only a publish whose 1 change is that seal key adds it.
func (s State) GainsSealKey(head policydoc.Doc) bool {
	r, ok := ownReadKey(s, head)
	return ok && r.SealKey == "" && (s.SealKey != "" || s.makesSealKey())
}

// InviteDevice is the rule that a device whose own read key has no seal key in its verified head makes no invite; it answers
// this device's `device`, the label that head gives its read key. The refusal matches [ErrNoSealKey], and it makes no network
// call and opens no key.
func (s State) InviteDevice(head policydoc.Doc) (string, error) {
	if r, ok := ownReadKey(s, head); ok && r.SealKey != "" {
		return r.Device, nil
	}
	return "", s.errNoSealKey(head.AdminThreshold)
}

func (s State) errNoSealKey(threshold uint64) error {
	switch s.sealKeyMaker() {
	case sealByApp:
		return ErrSealKeyInApp
	case sealByHelper:
		return errSealKeyByHelper
	case sealByNobody:
		return errSealKeyNoOwnKey
	case sealByCLI:
		if threshold > 1 {
			return errSealKeyByQuorum
		}
	}
	return errSealKeyByPublish
}
