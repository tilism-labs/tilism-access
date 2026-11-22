package sshsig

import (
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

// CheckAll runs the Go checks of [OpenSSHVerifier.VerifyAll] on the armored signatures over msg in namespace, stopping
// before ssh-keygen, and returns how many passed, the most ssh-keygen runs VerifyAll would start, or 0 on an error. It
// returns no [Verified], because a list that passes has not been seen by ssh-keygen.
func CheckAll(keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (passed int, err error) {
	got, err := checkAll(keys, namespace, msg, armored, need)
	if err != nil {
		return 0, err
	}
	return len(got), nil
}

type listed struct {
	index   int
	p       *signature
	armored []byte
	key     ssh.PublicKey
}

// checkAll returns the signatures by a key in keys that pass every Go check, in list order, or the error that refuses
// the list. It never starts a process.
func checkAll(keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) ([]listed, error) {
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}
	// A Verified always vouches for at least 1 signer, so a need below 1 and an empty list are refused here and are
	// not left for the caller to notice.
	if need < 1 {
		return nil, fmt.Errorf("%w: a need of %d", ErrQuorum, need)
	}
	if len(armored) == 0 {
		return nil, fmt.Errorf("%w: no signatures", ErrSignatureCount)
	}
	if len(armored) > MaxSignatures {
		return nil, fmt.Errorf("%w: %d signatures, want at most %d", ErrSignatureCount, len(armored), MaxSignatures)
	}
	parsed := make([]listed, 0, len(armored))
	seen := make(map[string]struct{}, len(armored))
	for i, a := range armored {
		p, err := parseArmored(a)
		if err != nil {
			return nil, atSignature(i, len(armored), err)
		}
		id := signerID(p.publicKey)
		if _, dup := seen[id]; dup {
			return nil, atSignature(i, len(armored), fmt.Errorf("%w: repeats an earlier signer", ErrDuplicateSigner))
		}
		seen[id] = struct{}{}
		parsed = append(parsed, listed{i, p, a, trustedKey(keys, p.publicKey)})
	}
	d := &digests{msg: msg}
	var passed []listed
	for _, l := range parsed {
		if l.key == nil {
			continue
		}
		err := l.p.inNamespace(namespace)
		if err == nil {
			err = l.p.check(l.key, namespace, d)
		}
		if err != nil {
			return nil, atSignature(l.index, len(armored), err)
		}
		passed = append(passed, l)
	}
	if len(passed) < need {
		err := fmt.Errorf("%w: %d trusted signers verified, %d needed", ErrQuorum, len(passed), need)
		if ignored := len(parsed) - len(passed); ignored > 0 {
			err = fmt.Errorf("%w: %w: %d signatures by keys outside the trusted set were ignored", err, ErrUntrustedKey, ignored)
		}
		return nil, err
	}
	return passed, nil
}

// Prune returns, in order, the first signature by each signer that passes every Go check of [CheckAll] in namespace
// under its own key, and nil for more than [MaxSignatures]. The uploader sets its verification cost, so the caller caps
// msg and rate-limits uploads before calling it.
func Prune(namespace string, msg []byte, armored [][]byte) [][]byte {
	if checkNamespace(namespace) != nil || len(armored) > MaxSignatures {
		return nil
	}
	d := &digests{msg: msg}
	seen := make(map[string]struct{}, len(armored))
	var kept [][]byte
	for _, a := range armored {
		p, err := parseArmored(a)
		if err != nil {
			continue
		}
		id := signerID(p.publicKey)
		if _, dup := seen[id]; dup {
			continue
		}
		pk, err := ssh.ParsePublicKey(p.publicKey)
		// check verifies over data built from namespace and never reads the blob's own namespace field, which checkAll
		// refuses on its own, so both are needed.
		if err != nil || p.inNamespace(namespace) != nil || p.check(pk, namespace, d) != nil {
			continue
		}
		seen[id] = struct{}{}
		kept = append(kept, a)
	}
	return kept
}

// Merge returns the signatures a store keeps from held and incoming: only those by a key of keys, compared by exact
// encoding so a FIDO twin cannot take a key's vote, 1 per key with held first, then [Prune]d. More than [MaxSignatures]
// keys wraps [ErrSignatureCount].
func Merge(namespace string, keys []ssh.PublicKey, msg []byte, held, incoming [][]byte) ([][]byte, error) {
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var kept [][]byte
	for _, a := range slices.Concat(held, incoming) {
		p, err := parseArmored(a)
		if err != nil || trustedKey(keys, p.publicKey) == nil {
			continue
		}
		if _, dup := seen[string(p.publicKey)]; !dup {
			seen[string(p.publicKey)] = struct{}{}
			kept = append(kept, a)
		}
	}
	if len(kept) > MaxSignatures {
		return nil, fmt.Errorf("%w: %d signers after the merge, want at most %d", ErrSignatureCount, len(kept), MaxSignatures)
	}
	return Prune(namespace, msg, kept), nil
}
