package sshsig

import "golang.org/x/crypto/ssh"

// Verified is message bytes that both this package and ssh-keygen accepted in one namespace, with the keys that signed
// them, and is the only way a verified message travels between packages. Only this package can make a non-zero one, and
// every accessor panics on the zero value, so a forged or unchecked Verified crashes instead of looking verified.
type Verified struct {
	ok        bool
	msg       []byte
	namespace string
	keys      []ssh.PublicKey
}

// newVerified wraps what a verifier accepted. It takes msg without copying it: the verifier copied the caller's slice
// before it read a byte and checked that copy, so nobody else holds msg.
func newVerified(msg []byte, namespace string, keys []ssh.PublicKey) Verified {
	return Verified{ok: true, msg: msg, namespace: namespace, keys: append([]ssh.PublicKey(nil), keys...)}
}

// valid panics on the zero value, which means the caller skipped the verifier: a bug in the caller and not an input to
// refuse.
func (v Verified) valid() {
	if !v.ok {
		panic("sshsig: use of a zero Verified, which no verifier produced")
	}
}

// Message returns a copy of the exact bytes that were verified. It panics on the zero Verified.
func (v Verified) Message() []byte {
	v.valid()
	return append([]byte(nil), v.msg...)
}

// Namespace returns the namespace the signatures were verified in. It panics on the zero Verified.
func (v Verified) Namespace() string {
	v.valid()
	return v.namespace
}

// Key returns the key that signed. It panics on the zero Verified and on one with several keys, where Keys is the
// accessor to use.
func (v Verified) Key() ssh.PublicKey {
	v.valid()
	if len(v.keys) != 1 {
		panic("sshsig: Key on a Verified with several signing keys")
	}
	return v.keys[0]
}

// Keys returns the distinct keys that signed, in the order of the signatures, at least 1. It panics on the zero
// Verified.
func (v Verified) Keys() []ssh.PublicKey {
	v.valid()
	return append([]ssh.PublicKey(nil), v.keys...)
}
