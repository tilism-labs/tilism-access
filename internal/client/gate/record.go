package gate

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ErrUseSignRecord refuses a [Gate.Register] of an owner record that holds a retire, which goes through the helper's
// `sign-record` so that the owner sees what it ends. Nothing was registered.
var ErrUseSignRecord = errors.New("gate: an owner record that holds a retire is signed by SignRecord alone")

// ErrNoSignRecord is a helper that cannot sign a retire: it answered `unknown command` to `sign-record`, or the signer is no
// exec helper. Nothing was signed or shown.
var ErrNoSignRecord = errors.New("gate: this signer can't sign retires; update it")

// holdsRetire reports whether msg is an owner record in [bundle.NamespaceRevokeOwner] that names a retire. A message that
// does not read as one is no such record here.
func holdsRetire(namespace string, msg []byte) bool {
	if namespace != bundle.NamespaceRevokeOwner {
		return false
	}
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
	if err != nil {
		return false
	}
	rev, _ := draft.DraftRevocation()
	return rev.Retire.Len() > 0
}

// SignRecord signs the owner record msg in [bundle.NamespaceRevokeOwner] under 1 approval of the helper's `sign-record` and
// returns the armored signature. named are the canonical bytes of the records that msg retires, in the order of first
// naming. A helper that has no `sign-record` gives [ErrNoSignRecord], which is no reason to sign msg on its own.
func (g *Gate) SignRecord(msg []byte, named [][]byte) ([]byte, error) {
	if err := g.checkBaseline(bundle.NamespaceRevokeOwner, msg); err != nil {
		return nil, err
	}
	sig, err := signer.SignRecord(g.signer, message{bundle.NamespaceRevokeOwner, msg}.document(), named)
	if errors.Is(err, signer.ErrRecordUnsupported) {
		return nil, fmt.Errorf("%w: %w", ErrNoSignRecord, err)
	}
	if err != nil {
		return nil, err
	}
	return sshsig.Assemble(g.PublicKey(), bundle.NamespaceRevokeOwner, msg, sig)
}
