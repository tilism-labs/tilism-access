package recoverykey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

var reasonErrors = map[string]error{
	"Type":        ErrType,
	"Unencrypted": ErrUnencrypted,
}

func TestCheckHoldsEveryCaseOfTheCorpus(t *testing.T) {
	cases, err := testvectors.Load("recoverykey")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("the recoverykey family has no case")
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			got, err := Check(c.File("key"), c.File("pub"))
			switch c.Want {
			case testvectors.Accept:
				if err != nil {
					t.Fatalf("Check = %v, want the key", err)
				}
				want, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(c.PublicKey))
				if perr != nil {
					t.Fatalf("the case's public key: %v", perr)
				}
				if !bytes.Equal(got.Marshal(), want.Marshal()) {
					t.Errorf("Check gave %s, want the case's %s", ssh.FingerprintSHA256(got), ssh.FingerprintSHA256(want))
				}
			case testvectors.Refuse:
				want, ok := reasonErrors[c.Reason]
				if !ok {
					t.Fatalf("the case's reason %q has no error here, so the reader can't be held to it", c.Reason)
				}
				if !errors.Is(err, want) {
					t.Errorf("Check = %v, want %v", err, want)
				}
			default:
				t.Fatalf("the case wants %q, which is neither accept nor refuse", c.Want)
			}
		})
	}
}

func acceptCase(t *testing.T) testvectors.Case {
	t.Helper()
	cases, err := testvectors.Load("recoverykey")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.ID == "recoverykey-accept-p256" {
			return c
		}
	}
	t.Fatal("the recoverykey family has no case recoverykey-accept-p256")
	return testvectors.Case{}
}

func rewritten(t *testing.T, raw []byte, edit func(h *header, k *keySection, opts *bcryptOptions)) []byte {
	t.Helper()
	block, _ := pem.Decode(raw)
	var h header
	if err := ssh.Unmarshal(bytes.TrimPrefix(block.Bytes, []byte(authMagic)), &h); err != nil {
		t.Fatal(err)
	}
	var k keySection
	if err := ssh.Unmarshal(h.Rest, &k); err != nil {
		t.Fatal(err)
	}
	var opts bcryptOptions
	if err := ssh.Unmarshal([]byte(h.KdfOpts), &opts); err != nil {
		t.Fatal(err)
	}
	edit(&h, &k, &opts)
	h.KdfOpts, h.Rest = string(ssh.Marshal(opts)), ssh.Marshal(k)
	return pem.EncodeToMemory(&pem.Block{Type: pemLabel, Bytes: append([]byte(authMagic), ssh.Marshal(h)...)})
}

func TestCheckRefusals(t *testing.T) {
	c := acceptCase(t)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edKey, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(c.File("key"))
	relabelled := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block.Bytes})
	tests := []struct {
		name string
		key  []byte
		pub  []byte
		want error
	}{
		{"an openssh-key-v1 key under another PEM label", relabelled, c.File("pub"), ErrFormat},
		{"text before the PEM block", append([]byte("a note\n"), c.File("key")...), c.File("pub"), ErrFormat},
		{"a file of 2 keys", rewritten(t, c.File("key"), func(h *header, _ *keySection, _ *bcryptOptions) { h.NumKeys = 2 }), c.File("pub"), ErrKeyCount},
		{"an ssh-ed25519 key", rewritten(t, c.File("key"), func(_ *header, k *keySection, _ *bcryptOptions) { k.PubKey = edKey.Marshal() }), ssh.MarshalAuthorizedKey(edKey), ErrType},
		{"a cipher other than aes256-ctr", rewritten(t, c.File("key"), func(h *header, _ *keySection, _ *bcryptOptions) { h.CipherName = "aes256-cbc" }), c.File("pub"), ErrCipher},
		{"a KDF other than bcrypt", rewritten(t, c.File("key"), func(h *header, _ *keySection, _ *bcryptOptions) { h.KdfName = "scrypt" }), c.File("pub"), ErrCipher},
		{"15 rounds of bcrypt", rewritten(t, c.File("key"), func(_ *header, _ *keySection, o *bcryptOptions) { o.Rounds = minRounds - 1 }), c.File("pub"), ErrKDFOptions},
		{"16 rounds of bcrypt, the least, which is taken", rewritten(t, c.File("key"), func(_ *header, _ *keySection, o *bcryptOptions) { o.Rounds = minRounds }), c.File("pub"), nil},
		{"1,001 rounds of bcrypt", rewritten(t, c.File("key"), func(_ *header, _ *keySection, o *bcryptOptions) { o.Rounds = maxRounds + 1 }), c.File("pub"), ErrKDFOptions},
		{"a public file of another key", c.File("key"), ssh.MarshalAuthorizedKey(otherKey), ErrPublicFile},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Check(tc.key, tc.pub); !errors.Is(err, tc.want) {
				t.Errorf("Check = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPublicKeysReadsTheHeaderOfAnyOpenSSHKeyFileWithoutItsPassphrase(t *testing.T) {
	t.Parallel()
	c := acceptCase(t)
	recovery, _, _, _, err := ssh.ParseAuthorizedKey(c.File("pub"))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ssh.MarshalPrivateKey(p384, "")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, err := ssh.NewPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		file []byte
		want []ssh.PublicKey
	}{
		{"a recovery key file, under its passphrase", c.File("key"), []ssh.PublicKey{recovery}},
		{"a plain P-384 key file", pem.EncodeToMemory(plain), []ssh.PublicKey{plainKey}},
		{"a file of 2 keys", withFirstKey(t, plain, recovery), []ssh.PublicKey{recovery, plainKey}},
		{"a file that is no OpenSSH private key file", c.File("pub"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PublicKeys(tc.file)
			same := func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }
			switch {
			case tc.want == nil && !errors.Is(err, ErrFormat):
				t.Errorf("PublicKeys = %v, %v, want %v", got, err, ErrFormat)
			case tc.want != nil && (err != nil || !slices.EqualFunc(got, tc.want, same)):
				t.Errorf("PublicKeys = %v, %v, want the %d keys of the file", got, err, len(tc.want))
			}
		})
	}
}

func withFirstKey(t *testing.T, block *pem.Block, first ssh.PublicKey) []byte {
	t.Helper()
	body, ok := bytes.CutPrefix(block.Bytes, []byte(authMagic))
	var h header
	if err := ssh.Unmarshal(body, &h); !ok || err != nil {
		t.Fatalf("the key file's header: %v", err)
	}
	h.NumKeys = 2
	h.Rest = append(ssh.Marshal(struct{ PubKey []byte }{first.Marshal()}), h.Rest...)
	return pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: append([]byte(authMagic), ssh.Marshal(h)...)})
}
