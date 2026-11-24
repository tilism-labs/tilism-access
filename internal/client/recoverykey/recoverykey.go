// Package recoverykey is the software recovery key file: an encrypted OpenSSH private key file and its public file, which
// the owner keeps offline. [Check] reads the pair before a passphrase is asked.
package recoverykey

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// The refusals of [Check]. No message holds a byte of the file, so a refusal never repeats a secret.
var (
	// ErrFormat is a file that is not 1 PEM block with the label OPENSSH PRIVATE KEY, with nothing but white space around it,
	// holding an openssh-key-v1 key.
	ErrFormat      = errors.New("recoverykey: the file is not an OpenSSH private key file")
	ErrKeyCount    = errors.New("recoverykey: the file holds other than 1 key")
	ErrType        = errors.New("recoverykey: the key is neither ssh-ed25519 nor ecdsa-sha2-nistp256")
	ErrUnencrypted = errors.New("recoverykey: the file is not encrypted")
	ErrCipher      = errors.New("recoverykey: the file is not encrypted with aes256-ctr under bcrypt")
	// ErrKDFOptions is a bcrypt salt that is not 16 bytes, or a count of rounds outside 16 to 1,000. The cap bounds the work
	// that a file can make a reader do before it asks for anything.
	ErrKDFOptions = errors.New("recoverykey: the bcrypt options are not a 16-byte salt and 16 to 1,000 rounds")
	ErrPublicFile = errors.New("recoverykey: the public file does not hold the key of the private key file")
)

const (
	cipherName = "aes256-ctr"
	kdfName    = "bcrypt"
	saltLen    = 16
	minRounds  = 16
	maxRounds  = 1000
	pemLabel   = "OPENSSH PRIVATE KEY"
	authMagic  = "openssh-key-v1\x00"
)

// types are the key types that a recovery key file holds, which [Types] hands out as a copy so that no caller can change
// what [Check] takes.
var types = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}

func Types() []string { return slices.Clone(types) }

type header struct {
	CipherName string
	KdfName    string
	KdfOpts    string
	NumKeys    uint32
	Rest       []byte `ssh:"rest"`
}

type keySection struct {
	PubKey  []byte
	Private []byte
}

type bcryptOptions struct {
	Salt   string
	Rounds uint32
}

// Check holds priv, a recovery key file, and pub, its public file, to the rules that can be checked before any passphrase is
// asked, and returns the key that both hold. The caller opens the private section through a parser that checks the check
// integers and the padding, and compares the key it opened with the key that Check returns.
func Check(priv, pub []byte) (ssh.PublicKey, error) {
	key, err := checkFile(priv)
	if err != nil {
		return nil, err
	}
	line, err := names.KeyLine(strings.TrimSpace(string(pub)))
	if err != nil {
		return nil, fmt.Errorf("%w: it is not 1 key line", ErrPublicFile)
	}
	if !bytes.Equal(line.Marshal(), key.Marshal()) {
		return nil, ErrPublicFile
	}
	return key, nil
}

func checkFile(priv []byte) (ssh.PublicKey, error) {
	block, ok := armoured(priv)
	if !ok {
		return nil, ErrFormat
	}
	body, ok := bytes.CutPrefix(block.Bytes, []byte(authMagic))
	if !ok {
		return nil, ErrFormat
	}
	var h header
	if err := ssh.Unmarshal(body, &h); err != nil {
		return nil, ErrFormat
	}
	if h.NumKeys != 1 {
		return nil, ErrKeyCount
	}
	var k keySection
	if err := ssh.Unmarshal(h.Rest, &k); err != nil {
		return nil, ErrFormat
	}
	key, err := ssh.ParsePublicKey(k.PubKey)
	switch {
	case err != nil:
		return nil, ErrFormat
	case !isType(key.Type()):
		return nil, ErrType
	}
	if err := checkEncryption(h); err != nil {
		return nil, err
	}
	return key, nil
}

// armoured is the 1 PEM block of priv, which must have the label OPENSSH PRIVATE KEY and no headers, with nothing but white
// space before or after it. pem.Decode alone skips any text before a block and returns the text after it.
func armoured(priv []byte) (*pem.Block, bool) {
	begin := []byte("-----BEGIN ")
	trimmed := bytes.TrimLeft(priv, " \t\r\n")
	if !bytes.HasPrefix(trimmed, begin) || bytes.Count(trimmed, begin) != 1 {
		return nil, false
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != pemLabel || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, false
	}
	return block, true
}

func isType(typ string) bool { return slices.Contains(types, typ) }

func checkEncryption(h header) error {
	switch {
	case h.CipherName == "none":
		return ErrUnencrypted
	case h.CipherName != cipherName || h.KdfName != kdfName:
		return ErrCipher
	}
	var opts bcryptOptions
	if err := ssh.Unmarshal([]byte(h.KdfOpts), &opts); err != nil || len(opts.Salt) != saltLen || opts.Rounds < minRounds || opts.Rounds > maxRounds {
		return ErrKDFOptions
	}
	return nil
}
