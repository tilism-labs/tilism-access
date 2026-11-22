package sshsig

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestVerifiedPanicsWhenItWasNotMadeByAVerifier(t *testing.T) {
	two := newVerified([]byte("m"), "ns", []ssh.PublicKey{ed25519Signer(t).PublicKey(), ed25519Signer(t).PublicKey()})
	for _, row := range []struct {
		name string
		use  func()
	}{
		{"the zero value's message", func() { Verified{}.Message() }},
		{"the zero value's namespace", func() { Verified{}.Namespace() }},
		{"the zero value's key", func() { Verified{}.Key() }},
		{"the zero value's keys", func() { Verified{}.Keys() }},
		{"the one key of a Verified with 2 keys", func() { two.Key() }},
	} {
		t.Run(row.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			row.use()
		})
	}
}
