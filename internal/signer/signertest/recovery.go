package signertest

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	recoveryCmd     = "sign-recovery-publish"
	recoveryRefused = "refusing to sign the recovery publish"
	recoveryMaxSigs = 15
	recoveryMaxSig  = 16_384
	// recoveryChunks is the pair's 4 chunks and the chunk of signatures, and a request has no chunk after them.
	recoveryChunks = 5
)

// signRecoveryPublish is `sign-recovery-publish`, and a helper with no state directory answers `unknown command`. It refuses while an
// [exclusive] call is open, an anchor is held or a baseline other than an unmatched recovery baseline is held, and unless the signatures
// pass both checks under the policy's recovery keys. On its yes it stores the policy as an unmatched recovery baseline and signs the pair.
func signRecoveryPublish(fault string, in io.Reader, out, errw io.Writer) int {
	st := stateFromEnv()
	if st == "" {
		return answer(errw, "unknown command "+recoveryCmd, 2)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return answer(errw, "reading stdin: "+err.Error(), 1)
	}
	chunks, sigs, err := readRecoveryRequest(data)
	if err != nil {
		return answer(errw, fmt.Sprintf("bad %s framing: %v", recoveryCmd, err), 1)
	}
	release, err := st.startRecoveryPublish()
	if err != nil {
		return answer(errw, recoveryRefused+": "+err.Error(), 1)
	}
	defer release()
	if fault == FaultDecline {
		return answer(errw, recoveryRefused+": the fault asked for it", 1)
	}
	if err := signedByRecoveryKey(context.Background(), chunks[1], sigs); err != nil {
		return answer(errw, recoveryRefused+": "+err.Error(), 1)
	}
	st.logApproval(recoveryCmd)
	if err := st.holdRecovery(chunks[1]); err != nil {
		return answer(errw, "storing the baseline: "+err.Error(), 1)
	}
	return printSignatures([][]byte{chunks[0], chunks[2]}, fault, out, errw)
}

// readRecoveryRequest is the 5 chunks of a request and the signatures that the fifth holds, which are the reasons of
// `bad sign-recovery-publish framing` when they are not.
func readRecoveryRequest(data []byte) (chunks, sigs [][]byte, err error) {
	if chunks, err = unframe(data); err != nil {
		return nil, nil, err
	}
	if len(chunks) != recoveryChunks {
		return nil, nil, fmt.Errorf("%d chunks, and the call takes %d", len(chunks), recoveryChunks)
	}
	for i := 0; i < pairChunks; i += 2 {
		if err := checkMessage(chunks[i], chunks[i+1]); err != nil {
			return nil, nil, err
		}
	}
	if sigs, err = unframe(chunks[recoveryChunks-1]); err != nil {
		return nil, nil, err
	}
	if len(sigs) < 1 || len(sigs) > recoveryMaxSigs {
		return nil, nil, fmt.Errorf("%d signatures, and the call takes 1 to %d", len(sigs), recoveryMaxSigs)
	}
	for _, s := range sigs {
		if len(s) < 1 || len(s) > recoveryMaxSig {
			return nil, nil, fmt.Errorf("a signature of %d bytes, and the call takes 1 to %d", len(s), recoveryMaxSig)
		}
	}
	return chunks, sigs, nil
}

// signedByRecoveryKey is nil when sigs, as a list, pass both checks over policy under its recovery keys with a need of 1. A
// signature that either check refuses refuses the list, whether it is by a recovery key or not a signature at all.
func signedByRecoveryKey(ctx context.Context, policy []byte, sigs [][]byte) error {
	draft, err := policydoc.ParseDraft(policy)
	if err != nil {
		return fmt.Errorf("the policy does not decode: %w", err)
	}
	var keys []ssh.PublicKey
	for _, line := range draft.DraftDoc().RecoveryKeys() {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return fmt.Errorf("a recovery key does not parse: %w", err)
		}
		keys = append(keys, key)
	}
	done, v, err := Verifier(ctx)
	if err != nil {
		return err
	}
	defer done()
	if _, err := v.VerifyAll(ctx, keys, policydoc.Namespace, policy, sigs, 1); err != nil {
		return fmt.Errorf("the signatures are not a recovery key's over the policy: %w", err)
	}
	return nil
}

// startRecoveryPublish checks the state before any prompt: no call of [exclusive] is open, the helper holds no anchor,
// and any baseline is an unmatched recovery baseline, which the new policy replaces. It marks the call open until
// release.
func (s state) startRecoveryPublish() (release func(), err error) {
	if release, err = s.start(recoveryCmd); err != nil {
		return nil, err
	}
	if err := errors.Join(s.noAnchor(), s.unmatchedOrNoBaseline()); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// unmatchedOrNoBaseline is nil when the helper holds no baseline, or holds a recovery publish that no `follow` entry has
// matched.
func (s state) unmatchedOrNoBaseline() error {
	held, err := s.read(baselineFile)
	if err != nil || held == "" {
		return err
	}
	if unmatched, err := s.exists(unmatchedFile); err != nil || !unmatched {
		return errors.Join(errors.New("it holds a baseline other than an unmatched recovery baseline"), err)
	}
	return nil
}
