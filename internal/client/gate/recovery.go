package gate

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

// ErrNoRecoveryCall is `unknown command` to `sign-recovery-publish`, and nothing is signed. It does not wrap
// [signer.ErrBatchUnsupported], because [Gate.SignPublish]'s path signs each document on its own on that error.
var ErrNoRecoveryCall = errors.New("gate: the signer answers unknown command to sign-recovery-publish")

// ErrEachAloneRefused is a recovery pair that [Gate.SignRecoveryEachAlone] won't sign on its own: the helper did not
// answer `follow` with `unknown command`, or an exec helper has no [Gate.WithConfirm] question. The message says which of
// the 2 failed.
var ErrEachAloneRefused = errors.New("gate: refusing to sign the recovery pair each on its own")

// SignRecoveryPublish signs the policy and key list of a recovery publish through `sign-recovery-publish`, with sigs, the
// recovery key's armored signatures over the policy. A signer with no such call is [ErrNoRecoveryCall], and nothing is signed
// on its own after it or a refusal. The gate needs [Gate.WithBaseline] and no chain, because a follow before the batch would
// refuse a recovery baseline.
func (g *Gate) SignRecoveryPublish(policy, keyList []byte, sigs [][]byte) (Signed, error) {
	batchOf := func(s ssh.Signer, p signer.Publish) (signer.Signatures, error) {
		signed, err := signer.SignRecoveryPublish(s, p.Policy, p.KeyList, sigs)
		if errors.Is(err, signer.ErrBatchUnsupported) {
			return signer.Signatures{}, fmt.Errorf("%w (%v)", ErrNoRecoveryCall, err) //nolint:errorlint // the cause is text here: wrapping it would let signPublish sign each document on its own
		}
		return signed, err
	}
	return g.signPublish(batchOf, Publish{Policy: policy, KeyList: keyList})
}

// SignRecoveryEachAlone signs the policy and key list of a recovery publish each on its own, holding the pair to
// [signer.CheckRecoveryPair] since no helper checks it. A signer that answers `follow` other than with `unknown command`,
// which would be left with no baseline, or an exec helper with no [Gate.WithConfirm], is [ErrEachAloneRefused].
func (g *Gate) SignRecoveryEachAlone(policy, keyList []byte) (Signed, error) {
	noBatch := func(s ssh.Signer, p signer.Publish) (signer.Signatures, error) {
		if err := g.checkEachAlone(s, p); err != nil {
			return signer.Signatures{}, err
		}
		return signer.Signatures{}, signer.ErrBatchUnsupported
	}
	return g.signPublish(noBatch, Publish{Policy: policy, KeyList: keyList})
}

// checkEachAlone is nil when the pair p is of the right shape and s may sign it on its own. It runs the checks that need no
// helper first, so that a refusal on them starts no process.
func (g *Gate) checkEachAlone(s ssh.Signer, p signer.Publish) error {
	if err := signer.CheckRecoveryPair(p); err != nil {
		return err
	}
	if signer.IsExecHelper(s) && g.ask == nil {
		return fmt.Errorf("%w: the helper shows the owner nothing of what it signs alone, and the gate has no question to ask", ErrEachAloneRefused)
	}
	switch _, err := signer.Follow(s, signer.FollowRequest{}); {
	case errors.Is(err, signer.ErrFollowUnsupported):
		return nil
	case err == nil:
		return fmt.Errorf("%w: the helper implements follow, so it keeps a baseline", ErrEachAloneRefused)
	default:
		return fmt.Errorf("%w: the helper's answer to follow: %w", ErrEachAloneRefused, err)
	}
}
