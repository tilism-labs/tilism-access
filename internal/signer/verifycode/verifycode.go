// Package verifycode holds the codes with which a host program's check of 1 signature answers, 1 for each
// [sshsig.Verdict]. It is a package of its own so that internal/signer and signertest both read them here.
package verifycode

import "github.com/tilism-labs/tilism-access/pkg/sshsig"

// The codes. Good is a signature that verifies, Refused is a check that ran to its end and refused, and None is a check
// that gave no verdict, which says nothing about the signature.
const (
	Good    = 0
	Refused = 1
	None    = 2
)

// Of is v's code. A Verdict that is none of the 3 is None, so that a value added later is never Good.
func Of(v sshsig.Verdict) int {
	switch v {
	case sshsig.VerdictGood:
		return Good
	case sshsig.VerdictRefused:
		return Refused
	case sshsig.VerdictNone:
	}
	return None
}

// Verdict is code's verdict. A code that is none of the 3 is [sshsig.VerdictNone].
func Verdict(code int) sshsig.Verdict {
	switch code {
	case Good:
		return sshsig.VerdictGood
	case Refused:
		return sshsig.VerdictRefused
	}
	return sshsig.VerdictNone
}
