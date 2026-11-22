package main

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// An input over its bound is refused before it is checked, and a Verdict that is none of the 3 is verifycode.None, so a
// value added later is never verifycode.Good.
func TestJudgeGivesEachVerdictItsCode(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	const ns = "tilism-test"
	message := []byte("the head policy")
	armored, err := sshsig.Sign(s, ns, message)
	if err != nil {
		t.Fatal(err)
	}
	keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	answers := func(v sshsig.Verdict, why string) func([]byte, []byte, string, string) (sshsig.Verdict, string) {
		return func([]byte, []byte, string, string) (sshsig.Verdict, string) { return v, why }
	}
	over := make([]byte, maxRequest+1)
	rows := []struct {
		name             string
		check            func([]byte, []byte, string, string) (sshsig.Verdict, string)
		armored, message []byte
		namespace, key   string
		wantCode         int
		wantReason       string
	}{
		{name: "a good signature", armored: armored, message: message, wantCode: verifycode.Good},
		{name: "a signature over another message", armored: armored, message: []byte("another policy"), wantCode: verifycode.Refused, wantReason: "BadSignature"},
		{name: "a check that gave no verdict", check: answers(sshsig.VerdictNone, "internal"), armored: armored, message: message, wantCode: verifycode.None, wantReason: judgeInternal},
		{name: "a Verdict that this version does not know, with a reason", check: answers(sshsig.Verdict(7), "Later"), armored: armored, message: message, wantCode: verifycode.None, wantReason: judgeInternal},
		{name: "a signature over 1 MiB", check: answers(sshsig.VerdictGood, ""), armored: over, message: message, wantCode: verifycode.None, wantReason: judgeInternal},
		{name: "a message over maxMessage", check: answers(sshsig.VerdictGood, ""), armored: armored, message: make([]byte, maxMessage+1), wantCode: verifycode.None, wantReason: judgeInternal},
		{name: "a namespace over its bound", check: answers(sshsig.VerdictGood, ""), armored: armored, message: message, namespace: strings.Repeat("n", maxNamespace+1), wantCode: verifycode.None, wantReason: judgeInternal},
		{name: "a key line over its bound", check: answers(sshsig.VerdictGood, ""), armored: armored, message: message, key: strings.Repeat("k", maxKeyLine+1), wantCode: verifycode.None, wantReason: judgeInternal},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			namespace, key := cmp.Or(r.namespace, ns), cmp.Or(r.key, keyLine)
			var code int
			var reason string
			if r.check == nil {
				code, reason = judge(r.armored, r.message, namespace, key)
			} else {
				code, reason = judgeBy(r.check, r.armored, r.message, namespace, key)
			}
			if code != r.wantCode || reason != r.wantReason {
				t.Errorf("got code %d with the reason %q, want %d with %q", code, reason, r.wantCode, r.wantReason)
			}
		})
	}
}

func TestTheMessageBoundHoldsEachDocumentTheAppChecks(t *testing.T) {
	for _, r := range []struct {
		name  string
		limit int
	}{{"a policy document", policydoc.MaxDocument}, {"a grants document", commonv1.MaxGrantsObject}} {
		if maxMessage < r.limit || !judgeable(0, r.limit, 0, 0) {
			t.Errorf("maxMessage is %d, and %s may be %d bytes", maxMessage, r.name, r.limit)
		}
	}
}
