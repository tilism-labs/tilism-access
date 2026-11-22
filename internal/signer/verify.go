package signer

import (
	"context"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// VerifyCallback is the host program's own check of 1 signature, for a program that cannot run ssh-keygen: armored over
// message in namespace, against the 1 trusted key keyLine, an authorized_keys line. It returns a code of [verifycode]:
// Good when the signature is good, Refused when the check ran to its end and refused it, and None or any other value
// for no verdict.
type VerifyCallback func(armored, message []byte, namespace, keyLine string) int

// CallbackCheck is the second check of a call into the host program: the [VerifyCallback] that ctx carries. A ctx with
// no callback gives a check whose every answer is no verdict, so the verifier fails its probe and nothing is accepted.
func CallbackCheck(ctx context.Context) sshsig.SecondCheck {
	cb, _ := callbacksOf(ctx)
	return callbackCheck{verify: cb.verify}
}

// callbackCheck asks verify synchronously, and the verifier stops waiting at its deadline, so the callback may outlive
// the verifier and the call into the host program must wait for every callback before it answers. A callback that
// panics is no verdict.
type callbackCheck struct{ verify VerifyCallback }

func (c callbackCheck) Check(_ context.Context, key ssh.PublicKey, namespace string, message, armored []byte) sshsig.Verdict {
	if c.verify == nil {
		return sshsig.VerdictNone
	}
	return verifycode.Verdict(c.verify(armored, message, namespace, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))))
}
