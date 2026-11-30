package bundle

import (
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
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

func TestAKeysPrintIsWhatSshKeygenPrintsForEachSupportedType(t *testing.T) {
	for _, row := range []struct {
		name        string
		plain, twin string
	}{
		{"ed25519", "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q", "SHA256:SDdP+YP/qPfiKI4bdQcNsCAmLPGNCfgCxdV2kmb906k"},
		{"ecdsa-p256", "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "SHA256:ct9K0m6JH6z+cFrV2STEBYLhmNowdM3vrmCuE5+7Pb8"},
		{"ecdsa-p384", "SHA256:+/EazwYsgzww+aM3eqXOWB0UqN1bRHirpLRmkPscrFE", ""},
		{"ecdsa-p521", "SHA256:4077Vh/bbq2acHlbYRa/z9kXRGziul4cnom5vucJBTw", ""},
		{"rsa-2048", "SHA256:0aUJdAZ7SOx1/rcyGjUbxwX31FIRbzC5PUGvcwnlVkQ", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			type form struct {
				key   ssh.PublicKey
				print string
			}
			plain := corpusKey(t, row.name)
			forms := []form{{plain, row.plain}}
			twin := twinOf(plain)
			if (twin != nil) != (row.twin != "") {
				t.Fatalf("twinOf = %v; want a twin %v", twin, row.twin != "")
			}
			if twin != nil {
				forms = append(forms, form{twin, row.twin})
			}
			for _, f := range forms {
				p := PrintOf(f.key)
				if got := p.String(); got != f.print {
					t.Errorf("%s: the print is %s; want %s, as ssh-keygen -l prints it", f.key.Type(), got, f.print)
				}
				if got := (KeyPrint{Fingerprint: p.Secret}).String(); got != row.plain {
					t.Errorf("%s: the secret's digest is %s; want %s, the print of the plain key on its point", f.key.Type(), got, row.plain)
				}
			}
		})
	}
}

func TestSecretDigestSplitsKeysAsSecretIDDoes(t *testing.T) {
	line := func(l string) ssh.PublicKey {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	p256 := line(testECDSAKey())
	keys := []struct {
		name string
		key  ssh.PublicKey
	}{
		{"ed25519 key 1", pub(1)},
		{"key 1's FIDO twin", line(testFIDOTwin(testKey(1)))},
		{"key 1's FIDO twin of another application", line(testFIDOTwinFor(testKey(1), "ssh:agent"))},
		{"ed25519 key 2", pub(2)},
		{"a P-256 key", p256},
		{"the P-256 key's FIDO twin", twinOf(p256)},
		{"a P-384 key", corpusKey(t, "ecdsa-p384")},
		{"an RSA key", corpusKey(t, "rsa-2048")},
	}
	for i, a := range keys {
		for _, b := range keys[i+1:] {
			if same, digest := sshsig.SecretID(a.key) == sshsig.SecretID(b.key), secretDigest(a.key) == secretDigest(b.key); same != digest {
				t.Errorf("%s and %s: 1 SecretID %v, but 1 secret's digest %v", a.name, b.name, same, digest)
			}
		}
	}
}

func corpusKey(t *testing.T, name string) ssh.PublicKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testvectors", "keys", name+".pub")) //nolint:gosec // G304: a fixed key of the corpus
	if err != nil {
		t.Fatal(err)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
