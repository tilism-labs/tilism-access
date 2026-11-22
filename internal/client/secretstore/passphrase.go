package secretstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// EncryptKey returns key, an unencrypted OpenSSH private key in PEM form, encrypted under passphrase in OpenSSH's own
// format, so that ssh-keygen and ssh can read it. The key's comment is not kept, and the caller clears key and
// passphrase.
func EncryptKey(key, passphrase []byte) ([]byte, error) {
	raw, err := ssh.ParseRawPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parsing the key: %w", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(raw, "", passphrase)
	if err != nil {
		return nil, fmt.Errorf("encrypting the key: %w", err)
	}
	return pem.EncodeToMemory(block), nil
}

// DecryptKey is the inverse of [EncryptKey]. The caller clears the key it gets back.
func DecryptKey(sealed, passphrase []byte) ([]byte, error) {
	raw, err := ssh.ParseRawPrivateKeyWithPassphrase(sealed, passphrase)
	if err != nil {
		return nil, fmt.Errorf("decrypting the key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(raw, "")
	if err != nil {
		return nil, fmt.Errorf("encoding the key: %w", err)
	}
	key := pem.EncodeToMemory(block)
	clear(block.Bytes)
	return key, nil
}

// publicKeyOf is the public key of key, an unencrypted private key. It refuses an encrypted one.
func publicKeyOf(key []byte) (ssh.PublicKey, error) {
	raw, err := ssh.ParseRawPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parsing the key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, fmt.Errorf("reading the key's public half: %w", err)
	}
	return signer.PublicKey(), nil
}

// encryptedPublicKeyOf is the public key that an OpenSSH-encrypted key carries in the clear. It refuses a key that is
// not encrypted, and an encrypted one of a format that has no clear public key.
func encryptedPublicKeyOf(sealed []byte) (ssh.PublicKey, error) {
	_, err := ssh.ParseRawPrivateKey(sealed)
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return nil, errors.New("the blob is a key that is not encrypted")
	case !errors.As(err, &missing):
		return nil, fmt.Errorf("the blob is not a sealed key: %w", err)
	case missing.PublicKey == nil:
		return nil, errors.New("the sealed key does not name its public key")
	}
	return missing.PublicKey, nil
}

func throwawayKey() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("making a throwaway key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("encoding a throwaway key: %w", err)
	}
	key := pem.EncodeToMemory(block)
	clear(block.Bytes)
	return key, nil
}
