package bundle

import (
	"bytes"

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
	case ssh.KeyAlgoSKED25519:
		var fido struct {
			Name        string
			Point       []byte
			Application string
		}
		if ssh.Unmarshal(k.Marshal(), &fido) != nil {
			return nil
		}
		wire = ssh.Marshal(struct {
			Name  string
			Point []byte
		}{ssh.KeyAlgoED25519, fido.Point})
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
	case ssh.KeyAlgoSKECDSA256:
		var fido struct {
			Name, Curve string
			Point       []byte
			Application string
		}
		if ssh.Unmarshal(k.Marshal(), &fido) != nil {
			return nil
		}
		wire = ssh.Marshal(struct {
			Name, Curve string
			Point       []byte
		}{ssh.KeyAlgoECDSA256, fido.Curve, fido.Point})
	default:
		return nil
	}
	twin, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return nil
	}
	return twin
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
