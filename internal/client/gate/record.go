package gate

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ErrUseSignRecord refuses a [Gate.Register] of an owner record that holds a retire, which goes through
// [Gate.SignRecord] so that the owner sees what it ends. Nothing was registered.
var ErrUseSignRecord = errors.New("gate: an owner record that holds a retire is signed by SignRecord alone")

// ErrUnreadableOwnerRecord refuses a [Gate.Register] of a message in the owner record's namespace that does not read as an
// owner record. The gate can't tell whether it holds a retire, and a retire must never be signed unseen.
var ErrUnreadableOwnerRecord = errors.New("gate: refusing to register a message in the owner record namespace that is no owner record")

// ConfirmRetire shows the owner the description of the record msg from the named records and returns nil only on a yes.
// [Gate.SignRecord] asks it when the signer can't show what a retire ends.
type ConfirmRetire func(msg []byte, named [][]byte) error

// retiresOf reports whether msg, in the owner record's namespace, names a retire. A message that does not read as an owner
// record is [ErrUnreadableOwnerRecord].
func retiresOf(msg []byte) (bool, error) {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrUnreadableOwnerRecord, err)
	}
	rev, _ := draft.DraftRevocation()
	return rev.Retire.Len() > 0, nil
}

// SignRecord signs the owner record msg in [bundle.NamespaceRevokeOwner] and returns the armored signature; named are the
// records that msg retires, in the order of first naming. A signer that can't show what a retire ends has confirm describe
// the record and signs only after the owner's yes. A nil confirm is then [signer.ErrRecordUnsupported], and nothing is
// signed.
func (g *Gate) SignRecord(msg []byte, named [][]byte, confirm ConfirmRetire) ([]byte, error) {
	if err := g.checkBaseline(bundle.NamespaceRevokeOwner, msg); err != nil {
		return nil, err
	}
	msg, named = bytes.Clone(msg), cloneAll(named)
	sig, err := signer.SignRecord(g.signer, message{bundle.NamespaceRevokeOwner, msg}.document(), named)
	switch {
	case errors.Is(err, signer.ErrRecordUnsupported):
		return g.signShown(msg, named, confirm, err)
	case err != nil:
		return nil, err
	}
	return sshsig.Assemble(g.PublicKey(), bundle.NamespaceRevokeOwner, msg, sig)
}

// signShown is the signature of msg by a signer that can't describe it: the owner's yes to confirm is the only thing that
// registers it. unsupported is the result when there is no confirm.
func (g *Gate) signShown(msg []byte, named [][]byte, confirm ConfirmRetire, unsupported error) ([]byte, error) {
	if confirm == nil {
		return nil, unsupported
	}
	if err := confirm(bytes.Clone(msg), cloneAll(named)); err != nil {
		return nil, err
	}
	g.register(bundle.NamespaceRevokeOwner, msg)
	return sshsig.Sign(g, bundle.NamespaceRevokeOwner, msg)
}
