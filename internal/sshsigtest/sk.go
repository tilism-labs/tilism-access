package sshsigtest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/ssh"
)

const Application = "ssh:"

// SK stands in for a FIDO authenticator: it signs the way PROTOCOL.u2f describes, with a software key, so the sk-* key
// types can be tested without a device. Flags is the authenticator data flags byte, and Counter its signature counter.
type SK struct {
	Flags   byte
	Counter uint32
	pub     ssh.PublicKey
	typ     string
	sign    func(in []byte) ([]byte, error)
}

// NewSK returns a signer with a new key of typ, ssh.KeyAlgoSKED25519 or ssh.KeyAlgoSKECDSA256. Its counter is 7.
func NewSK(typ string, flags byte) (*SK, error) {
	switch typ {
	case ssh.KeyAlgoSKED25519:
		pk, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("sshsigtest: %w", err)
		}
		sign := func(in []byte) ([]byte, error) { return ed25519.Sign(sk, in), nil }
		return newSK(typ, flags, append(LenPrefixed([]byte(typ)), LenPrefixed(pk)...), sign)
	case ssh.KeyAlgoSKECDSA256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("sshsigtest: %w", err)
		}
		return TwinOf(k, flags)
	}
	return nil, fmt.Errorf("sshsigtest: unsupported sk type %q", typ)
}

// TwinOf returns an SK whose key is the FIDO twin of the P-256 key k: the sk-ecdsa key on k's point, which a list of
// signatures counts as k itself and a verifier that trusts exact encodings does not. Its counter is 7.
func TwinOf(k *ecdsa.PrivateKey, flags byte) (*SK, error) {
	typ := ssh.KeyAlgoSKECDSA256
	point := elliptic.Marshal(elliptic.P256(), k.X, k.Y) //nolint:staticcheck // SA1019: the SSH wire form of the point is the uncompressed encoding
	sign := func(in []byte) ([]byte, error) {
		h := sha256.Sum256(in)
		r, ss, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			return nil, err
		}
		return ssh.Marshal(struct{ R, S *big.Int }{r, ss}), nil
	}
	return newSK(typ, flags, append(append(LenPrefixed([]byte(typ)), LenPrefixed([]byte("nistp256"))...), LenPrefixed(point)...), sign)
}

func newSK(typ string, flags byte, wire []byte, sign func([]byte) ([]byte, error)) (*SK, error) {
	pub, err := ssh.ParsePublicKey(append(wire, LenPrefixed([]byte(Application))...))
	if err != nil {
		return nil, fmt.Errorf("sshsigtest: %w", err)
	}
	return &SK{Flags: flags, Counter: 7, pub: pub, typ: typ, sign: sign}, nil
}

func (s *SK) PublicKey() ssh.PublicKey { return s.pub }

func (s *SK) RawSign(authenticatorData []byte) ([]byte, error) { return s.sign(authenticatorData) }

func (s *SK) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	app, msg := sha256.Sum256([]byte(Application)), sha256.Sum256(data)
	in := append(app[:], s.Flags)
	in = binary.BigEndian.AppendUint32(in, s.Counter)
	in = append(in, msg[:]...)
	blob, err := s.sign(in)
	if err != nil {
		return nil, err
	}
	rest := binary.BigEndian.AppendUint32([]byte{s.Flags}, s.Counter)
	return &ssh.Signature{Format: s.typ, Blob: blob, Rest: rest}, nil
}

// WebAuthn is an SK ECDSA key that signs in the webauthn format, which OpenSSH verifies and pkg/sshsig does not accept.
type WebAuthn struct{ *SK }

// Sign signs data in the format of webauthn-sk-ecdsa-sha2-nistp256@openssh.com, with a made-up origin.
func (w WebAuthn) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	const origin = "https://example.com"
	clientData := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(data) + `","origin":"` + origin + `"}`
	app, cd := sha256.Sum256([]byte(Application)), sha256.Sum256([]byte(clientData))
	signed := append(app[:], 0x01)
	signed = binary.BigEndian.AppendUint32(signed, w.Counter)
	signed = append(signed, cd[:]...)
	blob, err := w.RawSign(signed)
	if err != nil {
		return nil, err
	}
	rest := binary.BigEndian.AppendUint32([]byte{0x01}, w.Counter)
	rest = append(rest, LenPrefixed([]byte(origin))...)
	rest = append(rest, LenPrefixed([]byte(clientData))...)
	rest = append(rest, LenPrefixed(nil)...)
	return &ssh.Signature{Format: "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", Blob: blob, Rest: rest}, nil
}
