package main

import (
	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// judgeInternal is the reason of every [verifycode.None], as [sshsig.Judge] gives it, so that no text of the input leaves.
const judgeInternal = "internal"

// maxMessage bounds the message that TilismJudge copies: the largest policy or grants document that the app checks the
// signatures of, so that the phone never gives no verdict on a document that the Mac would follow.
const maxMessage = max(policydoc.MaxDocument, commonv1.MaxGrantsObject)

// maxNamespace and maxKeyLine bound the namespace and the key line that TilismJudge copies.
const (
	maxNamespace = 256
	maxKeyLine   = 64 << 10
)

// judgeable reports whether TilismJudge takes inputs of these lengths in bytes, none negative and each within its bound, so
// that a check can't make the app hold more.
func judgeable(armored, message, namespace, keyLine int) bool {
	within := func(n, limit int) bool { return n >= 0 && n <= limit }
	return within(armored, maxRequest) && within(message, maxMessage) && within(namespace, maxNamespace) && within(keyLine, maxKeyLine)
}

// judge is TilismJudge without the C types, as a [verifycode] code and a reason. The reason is "" for Good, the
// refusal's name for Refused, and judgeInternal for None, which is also the answer to an input over its bound
// ([judgeable]).
func judge(armored, message []byte, namespace, keyLine string) (code int, reason string) {
	return judgeBy(sshsig.Judge, armored, message, namespace, keyLine)
}

// judgeBy is judge with the check given. A Verdict that is none of the 3 is None ([verifycode.Of]).
func judgeBy(check func(armored, message []byte, namespace, keyLine string) (sshsig.Verdict, string), armored, message []byte, namespace, keyLine string) (code int, reason string) {
	if !judgeable(len(armored), len(message), len(namespace), len(keyLine)) {
		return verifycode.None, judgeInternal
	}
	v, why := check(armored, message, namespace, keyLine)
	switch code := verifycode.Of(v); code {
	case verifycode.Good:
		return code, ""
	case verifycode.Refused:
		return code, why
	}
	return verifycode.None, judgeInternal
}
