package testvectors

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

type keyHeader struct {
	cipher, kdf     string
	saltLen, rounds int
}

func readHeader(raw []byte) (keyHeader, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return keyHeader{}, errors.New("not an OPENSSH PRIVATE KEY block")
	}
	rest, ok := bytes.CutPrefix(block.Bytes, []byte("openssh-key-v1\x00"))
	if !ok {
		return keyHeader{}, errors.New("no openssh-key-v1 magic")
	}
	var fields [3][]byte
	for i := range fields {
		var err error
		if fields[i], rest, err = cutString(rest); err != nil {
			return keyHeader{}, err
		}
	}
	h := keyHeader{cipher: string(fields[0]), kdf: string(fields[1])}
	if h.kdf == "none" {
		return h, nil
	}
	salt, opts, err := cutString(fields[2])
	if err != nil {
		return keyHeader{}, err
	}
	if len(opts) != 4 {
		return keyHeader{}, fmt.Errorf("kdf options hold %d bytes after the salt, want a 4-byte rounds count", len(opts))
	}
	h.saltLen, h.rounds = len(salt), int(binary.BigEndian.Uint32(opts))
	return h, nil
}

func cutString(b []byte) (s, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("header cut short")
	}
	n := int64(binary.BigEndian.Uint32(b))
	if n > int64(len(b)-4) {
		return nil, nil, errors.New("header cut short")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func recoveryCases(t *testing.T, want string) []Case {
	t.Helper()
	all, err := Load("recoverykey")
	if err != nil {
		t.Fatal(err)
	}
	var out []Case
	for _, c := range all {
		if c.Want == want {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatalf("the recoverykey family has no %s case", want)
	}
	return out
}

func publicKeyOf(t *testing.T, id string, priv any) ssh.PublicKey {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return signer.PublicKey()
}

// typeBreach is how the key of c breaks the rule that fixes the private key file's type, and empty when the key holds to
// it, with the key's public key.
func typeBreach(t *testing.T, c Case) (ssh.PublicKey, string) {
	t.Helper()
	var (
		priv any
		err  error
	)
	if c.Passphrase == "" {
		priv, err = ssh.ParseRawPrivateKey(c.File("key"))
	} else {
		priv, err = ssh.ParseRawPrivateKeyWithPassphrase(c.File("key"), []byte(c.Passphrase))
	}
	if err != nil {
		t.Fatalf("the file does not open with the passphrase of the manifest: %v", err)
	}
	pub := publicKeyOf(t, c.ID, priv)
	if !names.RecoveryKeyFile.AllowsType(pub.Type()) {
		return pub, fmt.Sprintf("key type %s, want %s", pub.Type(), names.RecoveryKeyFile.Wanted())
	}
	return pub, ""
}

func sealHeader(t *testing.T, c Case) (keyHeader, string) {
	t.Helper()
	h, err := readHeader(c.File("key"))
	if err != nil {
		t.Fatal(err)
	}
	if h.cipher != "aes256-ctr" || h.kdf != "bcrypt" || h.saltLen != 16 || h.rounds < 16 || h.rounds > 1000 {
		return h, fmt.Sprintf("cipher %q, kdf %q, salt of %d bytes, %d rounds, want aes256-ctr, bcrypt, 16 bytes and 16 to 1,000 rounds", h.cipher, h.kdf, h.saltLen, h.rounds)
	}
	return h, ""
}

func TestRecoveryKeyAcceptCasesHoldTheFormOfRules2And3(t *testing.T) {
	for _, c := range recoveryCases(t, Accept) {
		t.Run(c.ID, func(t *testing.T) {
			pub, breach := typeBreach(t, c)
			if breach != "" {
				t.Error(breach)
			}
			if _, breach := sealHeader(t, c); breach != "" {
				t.Error(breach)
			}
			filePub, _, _, _, err := ssh.ParseAuthorizedKey(c.File("pub"))
			if err != nil {
				t.Fatalf("public file: %v", err)
			}
			recorded, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.PublicKey))
			if err != nil {
				t.Fatalf("recorded public key: %v", err)
			}
			if !bytes.Equal(filePub.Marshal(), pub.Marshal()) || !bytes.Equal(recorded.Marshal(), pub.Marshal()) {
				t.Errorf("public file, recorded key and private key do not share 1 wire form")
			}
		})
	}
}

func TestRecoveryKeyRefusalCasesBreakOnlyTheRuleOfTheirReason(t *testing.T) {
	for _, c := range recoveryCases(t, Refuse) {
		t.Run(c.ID, func(t *testing.T) {
			_, typ := typeBreach(t, c)
			h, seal := sealHeader(t, c)
			switch c.Reason {
			case "Type":
				if typ == "" || seal != "" {
					t.Errorf("type %q and seal %q, want a breach of the type alone", typ, seal)
				}
			case "Unencrypted":
				if typ != "" || h.cipher != "none" {
					t.Errorf("type %q and cipher %q, want an allowed type in a file with the cipher none", typ, h.cipher)
				}
			default:
				t.Errorf("the reason %q is not one of README.md's", c.Reason)
			}
		})
	}
}
