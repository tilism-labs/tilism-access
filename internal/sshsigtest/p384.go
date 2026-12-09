package sshsigtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"

	"golang.org/x/crypto/ssh"
)

// P384 is the P-384 signer whose scalar is the SHA-384 of label, so that a test's key is the same on every run and is no
// real key. Each label is 1 key.
func P384(label string) ssh.Signer {
	scalar := sha512.Sum384([]byte(label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar[:])
	if err != nil {
		panic(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		panic(err)
	}
	return s
}
