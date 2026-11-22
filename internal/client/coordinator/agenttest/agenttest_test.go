package agenttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"testing"

	"golang.org/x/crypto/ssh"
)

type recorder struct{ errors int }

func (*recorder) Helper()                   {}
func (r *recorder) Errorf(string, ...any)   { r.errors++ }
func (*recorder) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }

func TestAssertNoSecretFindsTheKeyInEachSpellingAndInsideASignedDocument(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	plain := pem.EncodeToMemory(block)
	seed := priv.Seed()
	plainText := func(s string) []byte { return []byte("x " + s) }
	text := func(s string) []byte { return []byte(`{"reason":"` + s + `"}`) }
	tests := []struct {
		name string
		body []byte
		leak bool
	}{
		{"a body that holds nothing of the key", text("the nightly migration"), false},
		{"the seed, raw", append([]byte("x"), seed...), true},
		{"the private key, raw", append([]byte("x"), priv...), true},
		{"the seed in hex", plainText(hex.EncodeToString(seed)), true},
		{"the seed in standard base64", plainText(base64.StdEncoding.EncodeToString(seed)), true},
		{"the seed in raw base64", plainText(base64.RawStdEncoding.EncodeToString(seed)), true},
		{"the private key in standard base64", plainText(base64.StdEncoding.EncodeToString(priv)), true},
		{"the OpenSSH key", plainText("-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk="), true},
		{"the seed in a document that travels as base64", []byte(`{"request":{"payload":"` +
			base64.StdEncoding.EncodeToString(text(hex.EncodeToString(seed))) + `","sig":"c2ln"}}`), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r recorder
			AssertNoSecret(&r, [][]byte{tc.body}, plain)
			if got := r.errors > 0; got != tc.leak {
				t.Errorf("AssertNoSecret reported %d times, want a report: %v", r.errors, tc.leak)
			}
		})
	}
}
