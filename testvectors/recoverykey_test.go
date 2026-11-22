package testvectors

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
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

func TestRecoveryKeyAcceptCasesHoldTheFormOfRules2And3(t *testing.T) {
	for _, c := range recoveryCases(t, Accept) {
		t.Run(c.ID, func(t *testing.T) {
			raw := c.File("key")
			priv, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(c.Passphrase))
			if err != nil {
				t.Fatalf("the passphrase of the manifest does not open the file: %v", err)
			}
			if typ := publicKeyOf(t, c.ID, priv).Type(); !slices.Contains([]string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}, typ) {
				t.Errorf("key type %s, want ssh-ed25519 or ecdsa-sha2-nistp256", typ)
			}
			h, err := readHeader(raw)
			if err != nil {
				t.Fatal(err)
			}
			if h.cipher != "aes256-ctr" || h.kdf != "bcrypt" || h.saltLen != 16 || h.rounds < 16 || h.rounds > 1000 {
				t.Errorf("cipher %q, kdf %q, salt of %d bytes, %d rounds, want aes256-ctr, bcrypt, 16 bytes and 16 to 1,000 rounds", h.cipher, h.kdf, h.saltLen, h.rounds)
			}
		})
	}
}

func TestRecoveryKeyRefusalCasesAreUnencrypted(t *testing.T) {
	for _, c := range recoveryCases(t, Refuse) {
		t.Run(c.ID, func(t *testing.T) {
			h, err := readHeader(c.File("key"))
			if err != nil {
				t.Fatal(err)
			}
			if h.cipher != "none" {
				t.Errorf("cipher %q, want none", h.cipher)
			}
		})
	}
}
