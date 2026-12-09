// Package sshsigtest builds SSHSIG signatures by hand, and FIDO signatures with software keys, that pkg/sshsig must
// refuse, for its tests and the generator of testvectors/, and it makes the fixed P-384 keys of any test. Production
// code never imports it.
package sshsigtest

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: forging a SHA-1 SSHSIG is how the tests show it is refused
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
	armorWidth = 70
)

// Forgery describes an SSHSIG built by hand. Zero fields take the values of a good signature, so a caller names only
// the one thing it breaks, and the signature is real over what the blob says, so nothing else is wrong with it.
type Forgery struct {
	Version *uint32 // nil means 1
	// Namespace is the namespace in the blob and in the signed data, and nil means the one given to [Forge].
	Namespace *string
	Reserved  string
	// BlobReserved, when not nil, is the reserved field of the blob alone, so the signature stays over an empty one.
	BlobReserved *string
	// BlobNamespace, when not nil, is the namespace field of the blob alone, so the signature stays over the namespace
	// given to [Forge].
	BlobNamespace *string
	HashAlg       *string // nil means sha512
	AfterSig      []byte
	SigMutate     func(*ssh.Signature)
}

func LenPrefixed(s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) //nolint:gosec // G115: test fields are a few hundred bytes
}

// Armor wraps blob in the SSH SIGNATURE header and footer with base64 lines of 70 characters. It is written apart from
// pkg/sshsig's own, so that a mistake there cannot hide in both sides of a test.
func Armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString(armorBegin + "\n")
	for len(enc) > armorWidth {
		out.WriteString(enc[:armorWidth] + "\n")
		enc = enc[armorWidth:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(out.String())
}

// Blob returns the bytes inside an armor block that is well formed. It is for blocks a signer made, and is no
// substitute for the strict reader of pkg/sshsig.
func Blob(armored []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSuffix(string(armored), "\n"), "\n")
	if len(lines) < 3 || lines[0] != armorBegin || lines[len(lines)-1] != armorEnd {
		return nil, errors.New("sshsigtest: not an armor block")
	}
	return base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
}

// Forge returns an armored SSHSIG over msg made by s according to f, in namespace unless f says another. It encodes
// with its own code, so a mistake in the encoder of pkg/sshsig cannot hide in both sides of a test.
func Forge(s ssh.Signer, namespace string, msg []byte, f Forgery) ([]byte, error) {
	version, hashAlg := uint32(1), "sha512"
	if f.Version != nil {
		version = *f.Version
	}
	if f.Namespace != nil {
		namespace = *f.Namespace
	}
	if f.HashAlg != nil {
		hashAlg = *f.HashAlg
	}
	var digest []byte
	switch hashAlg {
	case "sha1":
		h := sha1.Sum(msg) //nolint:gosec // G401: see the import
		digest = h[:]
	case "sha256":
		h := sha256.Sum256(msg)
		digest = h[:]
	case "sha384":
		h := sha512.Sum384(msg)
		digest = h[:]
	default:
		h := sha512.Sum512(msg)
		digest = h[:]
	}
	str := func(b, s []byte) []byte { return append(b, LenPrefixed(s)...) }
	var data []byte
	data = append(data, "SSHSIG"...)
	data = str(data, []byte(namespace))
	data = str(data, []byte(f.Reserved))
	data = str(data, []byte(hashAlg))
	data = str(data, digest)

	sig, err := s.Sign(rand.Reader, data)
	if err != nil {
		return nil, fmt.Errorf("sshsigtest: sign: %w", err)
	}
	if f.SigMutate != nil {
		f.SigMutate(sig)
	}

	reserved := f.Reserved
	if f.BlobReserved != nil {
		reserved = *f.BlobReserved
	}
	blobNamespace := namespace
	if f.BlobNamespace != nil {
		blobNamespace = *f.BlobNamespace
	}
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), version)
	blob = str(blob, s.PublicKey().Marshal())
	blob = str(blob, []byte(blobNamespace))
	blob = str(blob, []byte(reserved))
	blob = str(blob, []byte(hashAlg))
	blob = str(blob, ssh.Marshal(*sig))
	blob = append(blob, f.AfterSig...)
	return Armor(blob), nil
}
