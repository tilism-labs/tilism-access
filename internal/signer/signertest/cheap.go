package signertest

import (
	"context"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/internal/seam"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// CheapOpen is for a TestMain: signer decrypts each key file once per passphrase in the process, and not at every open with
// its 16 or more rounds of bcrypt. A wrong passphrase is never held, so it fails as it does without this.
func CheapOpen() {
	seam.ParseWithPassphrase = func(raw, pass []byte) (ssh.Signer, error) {
		return held("open\x00"+string(raw)+"\x00"+string(pass), func() (ssh.Signer, error) { return ssh.ParsePrivateKeyWithPassphrase(raw, pass) })
	}
}

// JudgeVerifier is the dual verifier with the Go judge as its second check in place of ssh-keygen, which would be a process for
// each signature: about 58,000 in a run of the publish package's tests. pkg/sshsig's tests hold ssh-keygen to the judge's
// verdicts, and a command that is given no verifier still runs ssh-keygen.
func JudgeVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	v, err := sshsig.NewVerifierWithSecondCheck(t.Context(), judgeCheck{})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type judgeCheck struct{}

// Check is held, because each step of a run checks the same signatures of the chain again.
func (judgeCheck) Check(_ context.Context, key ssh.PublicKey, namespace string, message, armored []byte) sshsig.Verdict {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	v, _ := held(strings.Join([]string{"judge", line, namespace, string(message), string(armored)}, "\x00"), func() (sshsig.Verdict, error) {
		v, _ := sshsig.Judge(armored, message, namespace, line)
		return v, nil
	})
	return v
}

// results holds what [held] computed, by key, for the life of the test process.
var results sync.Map

// held is compute's result for key, computed once: an error is returned and never held.
func held[V any](key string, compute func() (V, error)) (V, error) {
	if r, ok := results.Load(key); ok {
		v, _ := r.(V) // each key holds what 1 kind of compute returned
		return v, nil
	}
	v, err := compute()
	if err == nil {
		results.Store(key, v)
	}
	return v, err
}
