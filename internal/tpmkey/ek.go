package tpmkey

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// readChunks reads the size bytes of an NV index with read, at most chunk bytes at a time, and refuses a read that
// returns other than the length it was asked for. A size of 0 or over [MaxEKCertificate] and a chunk of 0 are refused
// before the first read: the size is what an index claims, and a chunk of 0 would never finish.
func readChunks(size, chunk uint16, read func(offset, n uint16) ([]byte, error)) ([]byte, error) {
	if size == 0 || size > MaxEKCertificate || chunk == 0 {
		return nil, fmt.Errorf("%w: an index of %d bytes read %d at a time", ErrEKCertificate, size, chunk)
	}
	out := make([]byte, 0, size)
	for offset := uint16(0); offset < size; {
		n := min(chunk, size-offset)
		b, err := read(offset, n)
		if err != nil {
			return nil, err
		}
		if len(b) != int(n) {
			return nil, fmt.Errorf("%w: the TPM returned %d bytes of the %d asked for", ErrEKCertificate, len(b), n)
		}
		out = append(out, b...)
		offset += n
	}
	return out, nil
}

// certificateOf is the outer DER element of index: what follows it is padding that must not reach a hash or an issuer.
// It refuses bytes that do not begin with a whole SEQUENCE, with [ErrEKCertificate].
func certificateOf(index []byte) ([]byte, error) {
	var cert cryptobyte.String
	if s := cryptobyte.String(index); !s.ReadASN1Element(&cert, cbasn1.SEQUENCE) {
		return nil, fmt.Errorf("%w: the index does not begin with a certificate", ErrEKCertificate)
	}
	return cert, nil
}

// EKIssuer is the issuer of the certificate der, as [pkix.RDNSequence.String] writes it, read without
// x509.ParseCertificate because some vendors' endorsement key certificates carry a negative serial number. It does not
// check the certificate against a root, and returns [ErrEKCertificate] for bytes that are not a certificate or that name
// no issuer.
func EKIssuer(der []byte) (string, error) {
	s := cryptobyte.String(der)
	var cert, tbs, issuer cryptobyte.String
	// The version is [0] EXPLICIT and absent from a v1 certificate. The serial and the signature algorithm are skipped
	// as raw elements, so that a negative serial passes.
	if !s.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.SkipASN1(cbasn1.INTEGER) || !tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) {
		return "", fmt.Errorf("%w: not a certificate", ErrEKCertificate)
	}
	var name pkix.RDNSequence
	if _, err := asn1.Unmarshal(issuer, &name); err != nil {
		return "", fmt.Errorf("%w: the issuer is not a name", ErrEKCertificate)
	}
	if str := name.String(); str != "" {
		return str, nil
	}
	return "", fmt.Errorf("%w: the issuer is empty", ErrEKCertificate)
}
