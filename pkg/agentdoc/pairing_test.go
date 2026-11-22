package agentdoc

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPairingCodeIsTheDerivationOfTheSpecAndBindsTheSeedAndTheWholeKey(t *testing.T) {
	const exampleKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24"
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(exampleKey))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ssh.NewPublicKey(ed25519.PublicKey(bytes.Repeat([]byte{7}, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	for _, row := range []struct {
		name string
		seed []byte
		key  ssh.PublicKey
		want string
	}{
		{"the example of the spec", seed, key, "7HTC2V2F"},
		{"another seed", bytes.Repeat([]byte{2}, ed25519.SeedSize), key, "VZQRXERT"},
		{"another key", seed, otherKey, "06VGFE6H"},
		{"a seed of 31 bytes", seed[1:], key, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := PairingCode(row.seed, row.key)
			if got != row.want || (err != nil) != (row.want == "") {
				t.Errorf("got %q and %v, want %q", got, err, row.want)
			}
		})
	}
}
