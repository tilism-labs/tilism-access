package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/signer/verifycode"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const verifyNamespace = "tlmaccess-test"

func signed(t *testing.T, msg []byte) (ssh.PublicKey, []byte) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, verifyNamespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey(), sig
}

func TestTheCallbackCheckAsksTheAppsCheck(t *testing.T) {
	msg := []byte("callback check")
	key, sig := signed(t, msg)
	line := key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
	for _, row := range []struct {
		name   string
		answer int
		want   error
	}{
		{name: "the app's check accepts", answer: verifycode.Good},
		{name: "a code out of range", answer: 7, want: sshsig.ErrCannotVerify},
	} {
		t.Run(row.name, func(t *testing.T) {
			cb := func(armored, message []byte, namespace, keyLine string) int {
				if namespace != verifyNamespace {
					return signertest.Check(armored, message, namespace, keyLine)
				}
				if string(armored) != string(sig) || string(message) != string(msg) || keyLine != line {
					t.Errorf("the callback got %q over %q against %q, want the signature, the message and %q", armored, message, keyLine, line)
				}
				return row.answer
			}
			v, err := sshsig.NewVerifierWithSecondCheck(t.Context(), CallbackCheck(WithCallbacks(t.Context(), nil, cb)))
			if err != nil {
				t.Fatalf("NewVerifierWithSecondCheck: %v", err)
			}
			if _, err = v.Verify(t.Context(), []ssh.PublicKey{key}, verifyNamespace, msg, sig); !errors.Is(err, row.want) {
				t.Errorf("Verify: got %v, want %v", err, row.want)
			}
		})
	}
}

func TestTheCallbackCheckWithNoCallbackGivesNoVerdict(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no callback registered": WithCallbacks(t.Context(), nil, nil),
		"not a call":             t.Context(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := sshsig.NewVerifierWithSecondCheck(t.Context(), CallbackCheck(ctx)); !errors.Is(err, sshsig.ErrOpenSSHUnsupported) {
				t.Errorf("NewVerifierWithSecondCheck: got %v, want ErrOpenSSHUnsupported", err)
			}
		})
	}
}
