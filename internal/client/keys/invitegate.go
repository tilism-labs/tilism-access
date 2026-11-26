package keys

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrNoSealKey is a device whose own read key has no seal key in its verified head, which makes no invite, because it could
// not approve its own invite. Nothing was signed or sent.
var ErrNoSealKey = errors.New("this device needs a seal key in your policy before it can make an invite, because it opens its own part of the invite with it")

var (
	errSealKeyByPublish      = noSealKey("Run tilism publish with policy.yaml as it was published, which adds this device's seal key and nothing else, and then make the invite again")
	errSealKeyByQuorum       = noSealKey("Your policy needs more than 1 of your admin keys to change a read key, so the seal key needs a publish of its own that they sign, which waits on co-signing (access#801)")
	ErrSealKeyInApp          = noSealKey("The tilism app adds this device's seal key, which tilism publish does not. Make the invite in the app")
	errSealKeyByHelper       = noSealKey(helperHoldsSealKey + helperPublishAdvice + ", and then make the invite again")
	errSealKeyByHelperQuorum = noSealKey(helperHoldsSealKey + HelperQuorumAdvice)
	errSealKeyNoOwnKey       = noSealKey("This device has no admin key of its own that tilism knows the kind of, so tilism makes it no seal key. Make the invite on another owner device")
)

const (
	helperHoldsSealKey  = "This device signs with a signer helper, which holds its seal key. "
	helperPublishAdvice = "Run tilism publish with policy.yaml as it was published, which asks the helper for its seal key and records it and nothing else"
	HelperQuorumAdvice  = "Your policy needs more than 1 of your admin keys to change a read key, and a signer helper signs only a publish that 1 admin key may sign, so this device can't record its seal key until a helper can co-sign a publish that needs more (access#801). A device invite of a new key brings that key's seal key in with its join"
)

func helperAdvice(threshold uint64) string {
	if threshold > 1 {
		return HelperQuorumAdvice
	}
	return helperPublishAdvice
}

func noSealKey(advice string) error { return fmt.Errorf("%w. %s", ErrNoSealKey, advice) }

func ownReadKey(s State, head policydoc.Doc) (policydoc.ReadKey, bool) {
	for _, r := range head.ReadKeys.All() {
		if names.SameKey(r.Key, s.ReadKey) {
			return r, true
		}
	}
	return policydoc.ReadKey{}, false
}

// GainsSealKey is whether a publish that follows head is to write this device's seal key: the seal key of the device's read
// key in head may be written over ([State.SetsSealKeyOf]), and this CLI or its signer helper holds the seal key. Only a
// publish whose 1 change is that seal key writes it, and only when it differs from head's.
func (s State) GainsSealKey(head policydoc.Doc) bool {
	r, ok := ownReadKey(s, head)
	return ok && s.SetsSealKeyOf(r) && (head.AdminThreshold <= 1 || r.SealKey == "") &&
		(s.SealKey != "" || s.makesSealKey() || s.SealKeyByHelper())
}

// SetsSealKeyOf is whether a publish whose only change is this device's seal key may write it over r: always when the seal
// key is the signer helper's, whose answer may move, and otherwise only where r has none, because a seal key that this CLI
// holds is only ever added.
func (s State) SetsSealKeyOf(r policydoc.ReadKey) bool { return r.SealKey == "" || s.SealKeyByHelper() }

// SealKeyDiffers is whether s records a seal key that head does not give this device's read key.
func (s State) SealKeyDiffers(head policydoc.Doc) bool {
	r, ok := ownReadKey(s, head)
	return ok && s.SealKey != "" && s.SealKey != r.SealKey
}

// ErrSealKeyChanged is a device whose signer helper answers a seal key other than the one that its verified head gives its read
// key, or answers none, so no entry of an invite would be sealed to the key that the helper holds. Nothing was signed or sent.
var ErrSealKeyChanged = errors.New("this device's signer helper does not hold the seal key that your policy gives this device, so it makes and approves no invite")

// CheckHelperSealKey is [State.InviteDevice] with the signer helper asked again, before an invite is signed or a seal opened. An
// answer that is not the seal key of this device's read key in the verified head, and never state.json, is [ErrSealKeyChanged],
// `unknown command` included. A failure of the helper wraps [signer.ErrHelper] or [signer.ErrHelperOutput], which is no verdict on
// the seal key.
func (a Admin) CheckHelperSealKey(ctx context.Context, s State, head policydoc.Doc) (string, error) {
	device, err := s.InviteDevice(head)
	if err != nil || !s.SealKeyByHelper() {
		return device, err
	}
	if _, err := a.checkedSealHelper(ctx, s, head, device); err != nil {
		return "", err
	}
	return device, nil
}

func (a Admin) checkedSealHelper(ctx context.Context, s State, head policydoc.Doc, device string) (*gate.Gate, error) {
	g, label, err := a.sealHelper(ctx, s)
	if err != nil {
		return nil, err
	}
	sealKey, err := askSealPub(g, label, device)
	if err != nil {
		return nil, err
	}
	switch r, _ := ownReadKey(s, head); {
	case sealKey == "":
		return nil, fmt.Errorf("%w. The helper holds no seal key, as it answers seal-pub with unknown command, so %q makes and approves no invite until its helper answers seal-pub", ErrSealKeyChanged, device)
	case sealKey != r.SealKey:
		return nil, fmt.Errorf("%w. %q makes and approves invites again once a publish records the helper's seal key. %s", ErrSealKeyChanged, device, helperAdvice(head.AdminThreshold))
	}
	return g, nil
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
		if threshold > 1 {
			return errSealKeyByHelperQuorum
		}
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
