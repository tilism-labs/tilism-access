package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const skApplication = "ssh:"

// twinOf returns the other form of the secret behind k, plain or FIDO, or nil for a key that has none. A revocation of
// 1 form has to name the other too, since a certificate or a KRL names a key by its encoding.
func twinOf(k ssh.PublicKey) ssh.PublicKey {
	var wire []byte
	switch k.Type() {
	case ssh.KeyAlgoED25519:
		var plain struct {
			Name  string
			Point []byte
		}
		if ssh.Unmarshal(k.Marshal(), &plain) != nil {
			return nil
		}
		wire = ssh.Marshal(struct {
			Name        string
			Point       []byte
			Application string
		}{ssh.KeyAlgoSKED25519, plain.Point, skApplication})
	case ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		plain, ok := plainWire(k)
		if !ok {
			return nil
		}
		wire = plain
	case ssh.KeyAlgoECDSA256:
		var plain struct {
			Name, Curve string
			Point       []byte
		}
		if ssh.Unmarshal(k.Marshal(), &plain) != nil {
			return nil
		}
		wire = ssh.Marshal(struct {
			Name, Curve string
			Point       []byte
			Application string
		}{ssh.KeyAlgoSKECDSA256, plain.Curve, plain.Point, skApplication})
	default:
		return nil
	}
	twin, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return nil
	}
	return twin
}

// plainWire is the wire encoding of the plain key on the point of the FIDO key k, and false for a key that is not an
// sk-ed25519 or sk-ecdsa key or whose wire form does not read back.
func plainWire(k ssh.PublicKey) ([]byte, bool) {
	fido, ok := names.ReadFIDO(k)
	switch {
	case !ok:
		return nil, false
	case k.Type() == ssh.KeyAlgoSKED25519:
		return ssh.Marshal(struct {
			Name  string
			Point []byte
		}{ssh.KeyAlgoED25519, fido.Point}), true
	}
	return ssh.Marshal(struct {
		Name, Curve string
		Point       []byte
	}{ssh.KeyAlgoECDSA256, fido.Curve, fido.Point}), true
}

// KeyPrint is what a revoked set keeps of 1 key form: the SHA-256 of its exact wire encoding, which `ssh-keygen -l`
// prints, and the SHA-256 of its secret's wire encoding ([secretDigest]), which a key and its FIDO twin share.
type KeyPrint struct {
	Fingerprint, Secret [sha256.Size]byte
}

func PrintOf(k ssh.PublicKey) KeyPrint {
	return KeyPrint{Fingerprint: sha256.Sum256(k.Marshal()), Secret: secretDigest(k)}
}

// String is the fingerprint as `ssh-keygen -l` prints it, "SHA256:" and the unpadded base64.
func (p KeyPrint) String() string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(p.Fingerprint[:])
}

func (p KeyPrint) secret() string { return string(p.Secret[:]) }

// compare orders prints by their fingerprints' bytes. 2 prints with 1 fingerprint have 1 secret, since the secret is read
// from the encoding that the fingerprint hashes.
func (p KeyPrint) compare(o KeyPrint) int { return bytes.Compare(p.Fingerprint[:], o.Fingerprint[:]) }

// secretDigest is the SHA-256 of the wire encoding of the plain key on k's point, so a key and its FIDO twin have 1
// digest. 2 keys have 1 digest exactly when they have 1 [sshsig.SecretID].
func secretDigest(k ssh.PublicKey) [sha256.Size]byte {
	if plain, ok := plainWire(k); ok {
		return sha256.Sum256(plain)
	}
	return sha256.Sum256(k.Marshal())
}

func secretOfKey(k ssh.PublicKey) string {
	d := secretDigest(k)
	return string(d[:])
}

// HostCert parses line as exactly 1 host certificate, with no options and no text after it, as the shape rule of the
// `host_cert` field. It does not check the signature or the validity window.
func HostCert(line string) (*ssh.Certificate, error) {
	k, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	c, isCert := k.(*ssh.Certificate)
	if err != nil || !isCert || c.CertType != ssh.HostCert || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, refuse(ErrKey, "host_cert %s is not 1 host certificate", quote([]byte(line)))
	}
	if !names.KeyText(line) {
		return nil, refuse(ErrKey, "host_cert %s has a character that is not printable ASCII, or a quote or a comma", quote([]byte(line)))
	}
	if err := names.KeyType(c.Key); err != nil {
		return nil, err
	}
	if err := names.OneSpelling(line, c); err != nil {
		return nil, err
	}
	return c, nil
}
