package hostedca

import (
	"bytes"
	"context"
	"encoding/hex"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

// Run is what the owner's device knows of the run that a binding answers: the tenant of its verified head, the anchor of
// the policy document it will publish, and its nonce. A run that no device could have made, such as a threshold of 0,
// matches no binding.
type Run struct {
	Tenant         string
	AdminKeys      []string
	AdminThreshold int
	Nonce          [NonceLen]byte
}

// Check verifies a binding for run and returns it, refusing at the first failed step with that step's sentinel; a nil
// relay is [ErrUnpinned]. The relay signature is verified before payload is read, because relay comes from the release's
// table and not from the object. A check with no verdict (sshsig.ErrCannotVerify) refuses nothing, so the device may run
// again with a new nonce.
func Check(ctx context.Context, v sigdoc.Verifier, relay ssh.PublicKey, run Run, payload []byte, sigs [][]byte) (Binding, error) {
	// A nil relay key is refused here and never left to how a verifier treats a nil key.
	if relay == nil {
		return Binding{}, ErrUnpinned
	}
	if len(sigs) != Signatures {
		return Binding{}, canon.Refuse(ErrCount, "%d signatures, and a binding carries %d", len(sigs), Signatures)
	}
	b, verified, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{relay}, 1, kind, payload, sigs[1:], DecodeBinding)
	if err != nil {
		return Binding{}, err
	}
	relayLine, err := names.KeyLine(b.RelayKey)
	if err != nil {
		return Binding{}, err
	}
	if !bytes.Equal(relayLine.Marshal(), relay.Marshal()) {
		return Binding{}, canon.Refuse(ErrRelayKey, "the binding names another relay key than the release's table")
	}
	ca, err := names.KeyLine(b.RoutineCA)
	if err != nil {
		return Binding{}, err
	}
	// The first signature covers the bytes that the second verified, so both cover 1 reading.
	if _, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{ca}, 1, kind, verified.Message(), sigs[:1], func(raw []byte) ([]byte, error) { return raw, nil }); err != nil {
		return Binding{}, err
	}
	return b, b.checkRun(run)
}

func (b Binding) checkRun(run Run) error {
	if b.Tenant != run.Tenant {
		return canon.Refuse(ErrTenant, "the binding is for tenant %s, and the run is for another", canon.Quote([]byte(b.Tenant)))
	}
	if !b.sameAnchor(run) {
		return canon.Refuse(ErrAnchor, "the binding's admin keys or admin_threshold are not the run's")
	}
	if nonce, err := hex.DecodeString(b.Nonce); err != nil || !bytes.Equal(nonce, run.Nonce[:]) {
		return canon.Refuse(ErrNonce, "the binding's nonce is not the run's")
	}
	return nil
}

func (b Binding) sameAnchor(run Run) bool {
	keys := make([]string, 0, b.AdminKeys.Len())
	for _, line := range b.AdminKeys.All() {
		keys = append(keys, line)
	}
	return run.HasAnchor(keys, b.AdminThreshold)
}

// HasAnchor reports whether keys, key lines, and threshold are the run's anchor: the same set of key encodings, whatever
// their order or comments, and an equal threshold. A key that reads as no key line is no anchor.
func (r Run) HasAnchor(keys []string, threshold uint64) bool {
	if len(keys) != len(r.AdminKeys) || threshold != uint64(r.AdminThreshold) { //nolint:gosec // a negative threshold wraps to a value that no anchor holds
		return false
	}
	want := map[string]bool{}
	for _, line := range r.AdminKeys {
		k, err := names.KeyLine(line)
		if err != nil {
			return false
		}
		want[string(k.Marshal())] = true
	}
	for _, line := range keys {
		k, err := names.KeyLine(line)
		if err != nil || !want[string(k.Marshal())] {
			return false
		}
	}
	return true
}
