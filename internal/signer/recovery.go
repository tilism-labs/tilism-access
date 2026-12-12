package signer

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	recoveryPublishCmd = "sign-recovery-publish"
	// recoveryDeclined is what a helper's stderr starts with when it refuses the recovery publish as a whole, before it
	// asks the owner anything.
	recoveryDeclined = "refusing to sign the recovery publish"
	// maxRecoverySigs is 1 below the cap of 16 signatures on a list, because the helper's own signature joins them on the
	// published policy.
	maxRecoverySigs = 15
)

// SignRecoveryPublish has the helper sign the policy and key list of a recovery publish under 1 approval, with sigs, the
// recovery key's signatures, which the helper verifies and which are not signed here. It is refused with [ErrShape] unless
// the pair has the shape of a later publish and sigs is 1 to 15 signatures of 1 to 16,384 bytes. After [ErrFramingRefused]
// or [ErrDeclined] the caller signs nothing on its own.
func SignRecoveryPublish(s ssh.Signer, policy, keyList Document, sigs [][]byte) (Signatures, error) {
	p := Publish{Policy: policy, KeyList: keyList}
	if err := checkRecovery(p, sigs); err != nil {
		return Signatures{}, err
	}
	e, err := execOf(s, ErrBatchUnsupported, "signs a batch")
	if err != nil {
		return Signatures{}, err
	}
	out, err := e.ask(recoveryPublishCmd, recoveryDeclined, 0, recoveryStdin(p, sigs))
	if err != nil {
		return Signatures{}, err
	}
	lines, err := parseSignatures(out, 2)
	if err != nil {
		return Signatures{}, err
	}
	return Signatures{Policy: lines[0], KeyList: lines[1]}, nil
}

// recoveryStdin needs no size check of its own: the parts' caps bound the request at the 4,514,089 bytes that a helper
// must take.
func recoveryStdin(p Publish, sigs [][]byte) []byte {
	return frameChunks(append(p.chunks(), frameChunks(sigs)))
}

// CheckRecoveryPair holds p, a publish of the policy and its key list alone, to the shape of a publish after the first
// ([ErrShape] otherwise). A caller that signs the pair on its own, where no helper checks it, runs it too.
func CheckRecoveryPair(p Publish) error { return checkPublish(p, false) }

// checkRecovery is every refusal of [SignRecoveryPublish] that comes before a helper is reached: the shape of the pair and
// the chunk of signatures.
func checkRecovery(p Publish, sigs [][]byte) error {
	if err := CheckRecoveryPair(p); err != nil {
		return err
	}
	return checkRecoverySigs(sigs)
}

// checkRecoverySigs holds the chunk of a recovery's signatures to what a helper takes. A helper that is sent more
// answers `bad sign-recovery-publish framing` and nothing else, so tlmaccess does not send it.
func checkRecoverySigs(sigs [][]byte) error {
	if len(sigs) < 1 || len(sigs) > maxRecoverySigs {
		return fmt.Errorf("%w: the recovery has %d signatures, and a helper takes 1 to %d", ErrShape, len(sigs), maxRecoverySigs)
	}
	for _, sig := range sigs {
		if len(sig) < 1 || len(sig) > maxFollowSig {
			return fmt.Errorf("%w: the recovery has a signature of %d bytes, and a helper takes 1 to %d", ErrShape, len(sig), maxFollowSig)
		}
	}
	return nil
}
