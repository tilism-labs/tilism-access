package sshsig

import (
	"errors"

	"golang.org/x/crypto/ssh"
)

// Verdict is the answer of [Judge]. Its zero value is [VerdictNone], so a Verdict that nothing set is never a
// [VerdictGood].
type Verdict uint8

const (
	// VerdictNone means the check did not run to its end, so it says nothing about the signature.
	VerdictNone Verdict = iota
	VerdictGood
	// VerdictRefused means the check ran to its end and refused.
	VerdictRefused
)

// reasonInternal is the reason of a [VerdictNone]. It is a fixed word, so that no text of the input or of a panic
// leaves [Judge].
const reasonInternal = "internal"

type reasonRow struct {
	err  error
	name string
	none bool
}

// reasons maps each sentinel to the name of its reason in the refusals table. An entry with none set is no verdict on
// the signature (CannotVerify, OpenSSHMissing, OpenSSHUnsupported), and [Judge] gives those [VerdictNone], not
// [VerdictRefused].
var reasons = []reasonRow{
	{err: ErrArmor, name: "Armor"},
	{err: ErrFormat, name: "Format"},
	{err: ErrNamespace, name: "Namespace"},
	{err: ErrHashAlgorithm, name: "HashAlgorithm"},
	{err: ErrSignatureAlgorithm, name: "SignatureAlgorithm"},
	{err: ErrUntrustedKey, name: "UntrustedKey"},
	{err: ErrBadSignature, name: "BadSignature"},
	{err: ErrUserPresence, name: "UserPresence"},
	{err: ErrKeyLine, name: "KeyLine"},
	{err: ErrSignatureCount, name: "SignatureCount"},
	{err: ErrDuplicateSigner, name: "DuplicateSigner"},
	{err: ErrQuorum, name: "Quorum"},
	{err: ErrOpenSSHRefused, name: "OpenSSHRefused"},
	{err: ErrCannotVerify, name: "CannotVerify", none: true},
	{err: ErrOpenSSHMissing, name: "OpenSSHMissing", none: true},
	{err: ErrOpenSSHUnsupported, name: "OpenSSHUnsupported", none: true},
}

// verdictOf returns [VerdictRefused] with a name only when a non-nil err matches exactly 1 entry that is a refusal. An
// error that matches none, or 2 or more, is [VerdictNone].
func verdictOf(err error) (Verdict, string) {
	var hit *reasonRow
	for i := range reasons {
		if !errors.Is(err, reasons[i].err) {
			continue
		}
		if hit != nil {
			return VerdictNone, reasonInternal
		}
		hit = &reasons[i]
	}
	if hit == nil || hit.none {
		return VerdictNone, reasonInternal
	}
	return VerdictRefused, hit.name
}

// Judge is the iPhone app's check of 1 signature; code that acts on a signature calls [OpenSSHVerifier.Verify]. It
// returns [VerdictGood], [VerdictRefused] with the refusal's name, or [VerdictNone] with reason "internal" for any
// other outcome, a panic included. VerdictNone says nothing about the signature, so a caller must neither accept on it
// nor count it as a bad signature.
func Judge(armored, message []byte, namespace, keyLine string) (Verdict, string) {
	return judge(Verify, armored, message, namespace, keyLine)
}

func judge(verify func([]ssh.PublicKey, string, []byte, []byte) (ssh.PublicKey, error), armored, message []byte, namespace, keyLine string) (v Verdict, reason string) {
	defer func() {
		if recover() != nil {
			v, reason = VerdictNone, reasonInternal
		}
	}()
	keys, err := ParseKeys([]string{keyLine})
	if err == nil {
		_, err = verify(keys, namespace, message, armored)
	}
	if err == nil {
		return VerdictGood, ""
	}
	return verdictOf(err)
}
