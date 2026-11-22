package bundle

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestTwinOfIsTheOtherFormOfTheSameSecret(t *testing.T) {
	fromLine := func(line string) ssh.PublicKey {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	publicOf := func(priv any) ssh.PublicKey {
		k, err := ssh.NewPublicKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256 := fromLine(testECDSAKey())
	for _, row := range []struct {
		name string
		in   ssh.PublicKey
		want string
	}{
		{"an ed25519 key", pub(1), ssh.KeyAlgoSKED25519},
		{"a FIDO ed25519 key", fromLine(testFIDOTwin(testKey(1))), ssh.KeyAlgoED25519},
		{"an ECDSA P-256 key", p256, ssh.KeyAlgoSKECDSA256},
		{"a FIDO ECDSA P-256 key", twinOf(p256), ssh.KeyAlgoECDSA256},
		{"an RSA key, which has no FIDO form", publicOf(&rsaKey.PublicKey), ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			twin := twinOf(row.in)
			if row.want == "" {
				if twin != nil {
					t.Fatalf("twinOf is a %s key; want none", twin.Type())
				}
				return
			}
			if twin == nil || twin.Type() != row.want {
				t.Fatalf("twinOf = %v; want a %s key", twin, row.want)
			}
			if sshsig.SecretID(twin) != sshsig.SecretID(row.in) {
				t.Errorf("the twin is another secret")
			}
			if back := twinOf(twin); back == nil || blob(back) != blob(row.in) {
				t.Errorf("the twin of the twin is not the key")
			}
		})
	}
}
