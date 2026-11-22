package sshsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"unicode"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"
)

const (
	magic      = "SSHSIG"
	sigVersion = 1
	// hashSHA512 is the hash Sign uses. Verify also takes sha256, which PROTOCOL.sshsig allows.
	hashSHA512    = "sha512"
	hashSHA256    = "sha256"
	reservedField = ""
	// skFieldsLen is the flags byte and the uint32 counter that follow a FIDO signature.
	skFieldsLen = 5
	// userPresence is the flags bit that says the user touched the key.
	userPresence = 0x01
)

// MessageSigner is a signer that wants the message behind the preimage it signs, such as a device that shows the
// message to its owner first. Sign hands it both. The signer checks that the preimage commits to the message.
type MessageSigner interface {
	SignMessage(data, msg []byte) (*ssh.Signature, error)
}

// Preimage returns the data an SSHSIG signature is made over: it commits to the namespace and to the SHA-512 of msg.
// A signer that holds the key out of process signs this, and [Assemble] turns its answer into the signature.
func Preimage(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	return signedData(namespace, reservedField, hashSHA512, h[:])
}

func signedData(namespace, reserved, hashAlg string, digest []byte) []byte {
	out := []byte(magic)
	out = appendString(out, []byte(namespace))
	out = appendString(out, []byte(reserved))
	out = appendString(out, []byte(hashAlg))
	return appendString(out, digest)
}

// appendString appends an RFC 4251 string. A string over 4 GiB has no encoding and no caller builds one, so it is a
// programming error.
func appendString(dst, s []byte) []byte {
	if uint64(len(s)) > math.MaxUint32 {
		panic("sshsig: a field over 4 GiB cannot be encoded")
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // G115: bounded by the check above
	return append(dst, s...)
}

func readString(s *cryptobyte.String) ([]byte, bool) {
	var n uint32
	var out []byte
	if !s.ReadUint32(&n) || uint64(n) > uint64(len(*s)) || !s.ReadBytes(&out, int(n)) {
		return nil, false
	}
	return out, true
}

// PreimageNamespace returns the namespace a [Preimage] commits to. ok is false for data that is not a preimage: a
// wrong magic, a truncated or extended field, an empty namespace, a non-empty reserved field, or a hash algorithm
// whose digest has the wrong length.
func PreimageNamespace(data []byte) (ns string, ok bool) {
	s := cryptobyte.String(data)
	var gotMagic, namespace, reserved, alg, digest []byte
	var ok1, ok2, ok3, ok4 bool
	if !s.ReadBytes(&gotMagic, len(magic)) || string(gotMagic) != magic {
		return "", false
	}
	namespace, ok1 = readString(&s)
	reserved, ok2 = readString(&s)
	alg, ok3 = readString(&s)
	digest, ok4 = readString(&s)
	if !ok1 || !ok2 || !ok3 || !ok4 || !s.Empty() {
		return "", false
	}
	h, allowed := lookupHash(string(alg))
	if checkNamespace(string(namespace)) != nil || len(reserved) != 0 || !allowed || len(digest) != h.size {
		return "", false
	}
	return string(namespace), true
}

type hashAlgorithm struct {
	size int
	sum  func(msg []byte) []byte
}

// lookupHash is the one list of the hash algorithms Verify accepts. PreimageNamespace and hashMessage both read it, so
// they cannot disagree.
func lookupHash(alg string) (hashAlgorithm, bool) {
	switch alg {
	case hashSHA256:
		return hashAlgorithm{sha256.Size, func(m []byte) []byte { h := sha256.Sum256(m); return h[:] }}, true
	case hashSHA512:
		return hashAlgorithm{sha512.Size, func(m []byte) []byte { h := sha512.Sum512(m); return h[:] }}, true
	default:
		return hashAlgorithm{}, false
	}
}

func hashMessage(alg string, msg []byte) ([]byte, error) {
	h, ok := lookupHash(alg)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrHashAlgorithm, clip(alg))
	}
	return h.sum(msg), nil
}

// Sign returns the armored detached signature of msg in namespace, made by s. An RSA signer must be an
// [ssh.AlgorithmSigner], because the default RSA signature uses SHA-1, which this package refuses; whatever the signer
// returns is verified before it is armored.
func Sign(s ssh.Signer, namespace string, msg []byte) ([]byte, error) {
	if s == nil {
		return nil, errors.New("sshsig: no signer")
	}
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}
	pk := s.PublicKey()
	if pk == nil {
		return nil, errors.New("sshsig: signer has no public key")
	}
	data := Preimage(namespace, msg)
	var (
		sig *ssh.Signature
		err error
	)
	switch ms, isMS := s.(MessageSigner); {
	case isMS:
		sig, err = ms.SignMessage(data, msg)
	case pk.Type() == ssh.KeyAlgoRSA:
		as, isAS := s.(ssh.AlgorithmSigner)
		if !isAS {
			return nil, fmt.Errorf("%w: an RSA signer must choose rsa-sha2-512, and this one cannot", ErrSignatureAlgorithm)
		}
		sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	default:
		sig, err = s.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, fmt.Errorf("sshsig: signer: %w", err)
	}
	return Assemble(pk, namespace, msg, sig)
}

// Assemble armors sig, made by pk over [Preimage](namespace, msg), as an SSHSIG signature. It refuses a signature
// that does not verify under the rules of [Verify], so a helper process cannot hand back one for other bytes or one
// that Verify would refuse.
func Assemble(pk ssh.PublicKey, namespace string, msg []byte, sig *ssh.Signature) ([]byte, error) {
	if pk == nil || sig == nil {
		return nil, fmt.Errorf("%w: no key or no signature", ErrBadSignature)
	}
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}
	if err := verifySignature(pk, Preimage(namespace, msg), sig); err != nil {
		return nil, fmt.Errorf("sshsig: signer produced a signature that is not acceptable: %w", err)
	}
	p := signature{
		publicKey: pk.Marshal(), namespace: []byte(namespace), reserved: []byte(reservedField),
		hashAlg: []byte(hashSHA512), sig: ssh.Marshal(*sig),
	}
	return armor(p.marshal()), nil
}

type signature struct {
	publicKey, namespace, reserved, hashAlg, sig []byte
}

// marshal is the only encoder of the blob that parseBlob reads, so a blob that parses and marshals back to the same
// bytes has one encoding.
func (p *signature) marshal() []byte {
	blob := binary.BigEndian.AppendUint32([]byte(magic), sigVersion)
	for _, f := range [][]byte{p.publicKey, p.namespace, p.reserved, p.hashAlg, p.sig} {
		blob = appendString(blob, f)
	}
	return blob
}

// parseBlob splits a decoded blob into its fields. It accepts version 1 only and nothing after the last field.
func parseBlob(raw []byte) (*signature, error) {
	s := cryptobyte.String(raw)
	var gotMagic []byte
	var version uint32
	var p signature
	if !s.ReadBytes(&gotMagic, len(magic)) || string(gotMagic) != magic {
		return nil, fmt.Errorf("%w: not an SSHSIG blob", ErrFormat)
	}
	if !s.ReadUint32(&version) || version != sigVersion {
		return nil, fmt.Errorf("%w: version %d is not %d", ErrFormat, version, sigVersion)
	}
	for _, dst := range []*[]byte{&p.publicKey, &p.namespace, &p.reserved, &p.hashAlg, &p.sig} {
		field, ok := readString(&s)
		if !ok {
			return nil, fmt.Errorf("%w: truncated", ErrFormat)
		}
		*dst = field
	}
	if !s.Empty() {
		return nil, fmt.Errorf("%w: %d bytes after the signature", ErrFormat, len(s))
	}
	if len(p.reserved) != 0 {
		return nil, fmt.Errorf("%w: reserved field is not empty", ErrFormat)
	}
	return &p, nil
}

// Verify checks an armored SSHSIG over msg in namespace against keys and returns the key that made it, never trusting the
// key the signature carries. It is only the Go half: code that acts on a signature calls [OpenSSHVerifier.Verify], and
// Verify returns a bare key so nothing can be built from the Go half alone.
func Verify(keys []ssh.PublicKey, namespace string, msg, armored []byte) (ssh.PublicKey, error) {
	if err := checkNamespace(namespace); err != nil {
		return nil, err
	}
	p, err := parseArmored(armored)
	if err != nil {
		return nil, err
	}
	if err := p.inNamespace(namespace); err != nil {
		return nil, err
	}
	pk := trustedKey(keys, p.publicKey)
	if pk == nil {
		return nil, ErrUntrustedKey
	}
	if err := p.check(pk, namespace, &digests{msg: msg}); err != nil {
		return nil, err
	}
	return pk, nil
}

// Namespace returns the namespace that the armored signature names and verifies nothing else, refusing one outside
// Verify's grammar with [ErrNamespace]. The answer is unverified: a caller routes with it or refuses early with it, and
// never trusts it.
func Namespace(armored []byte) (string, error) {
	p, err := parseArmored(armored)
	if err != nil {
		return "", err
	}
	if err := checkNamespace(string(p.namespace)); err != nil {
		return "", err
	}
	return string(p.namespace), nil
}

// Signer returns the key that the armored signature carries and verifies nothing else. The answer is unverified, since
// whoever made the bytes chose the key: a caller uses it to pick keys or match signatures by signer, and never trusts
// it.
func Signer(armored []byte) (ssh.PublicKey, error) {
	p, err := parseArmored(armored)
	if err != nil {
		return nil, err
	}
	pk, err := ssh.ParsePublicKey(p.publicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: the key does not parse: %w", ErrFormat, err)
	}
	return pk, nil
}

func parseArmored(armored []byte) (*signature, error) {
	raw, err := dearmor(armored)
	if err != nil {
		return nil, err
	}
	return parseBlob(raw)
}

// trustedKey returns the key of keys whose encoding is blob, or nil. It never parses blob, so a signature by an unknown
// key costs only comparisons.
func trustedKey(keys []ssh.PublicKey, blob []byte) ssh.PublicKey {
	for _, k := range keys {
		if k != nil && bytes.Equal(k.Marshal(), blob) {
			return k
		}
	}
	return nil
}

// signerID names the secret behind a public key blob, so a FIDO key and its software twin on the same point have 1 name.
// Whoever holds one secret can sign as the other, so counting the twins as 2 signers would let 1 secret fill 2 places in
// a quorum.
func signerID(blob []byte) string {
	s := cryptobyte.String(blob)
	typ, ok := readString(&s)
	if ok {
		switch string(typ) {
		case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519:
			if point, ok := readString(&s); ok {
				return "ed25519:" + string(point)
			}
		case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
			curve, ok1 := readString(&s)
			point, ok2 := readString(&s)
			if ok1 && ok2 {
				return "ecdsa:" + string(curve) + ":" + string(point)
			}
		}
	}
	return "blob:" + string(blob)
}

// SecretID names the secret behind pk, for a caller that must not count a key and its FIDO twin as 2 keys. 2 keys with
// 1 SecretID are 1 secret: whoever holds it signs as both.
func SecretID(pk ssh.PublicKey) string { return signerID(pk.Marshal()) }

type digests struct {
	msg  []byte
	sums map[string][]byte
}

// of refuses an algorithm the package does not accept, so the one place that hashes is the only place that reads the
// algorithm, and a check that runs before of() runs before any hashing.
func (d *digests) of(alg string) ([]byte, error) {
	if sum, ok := d.sums[alg]; ok {
		return sum, nil
	}
	sum, err := hashMessage(alg, d.msg)
	if err != nil {
		return nil, err
	}
	if d.sums == nil {
		d.sums = make(map[string][]byte, 2)
	}
	d.sums[alg] = sum
	return sum, nil
}

func (p *signature) inNamespace(namespace string) error {
	if string(p.namespace) != namespace {
		return fmt.Errorf("%w: signature is for %q, want %q", ErrNamespace, clip(string(p.namespace)), namespace)
	}
	return nil
}

// check asks d for a digest only now, so a signature by a key the caller does not trust, which never gets here, costs
// no hash of the message.
func (p *signature) check(pk ssh.PublicKey, namespace string, d *digests) error {
	digest, err := d.of(string(p.hashAlg))
	if err != nil {
		return err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(p.sig, &sig); err != nil {
		return fmt.Errorf("%w: signature field: %w", ErrFormat, err)
	}
	return verifySignature(pk, signedData(namespace, reservedField, string(p.hashAlg), digest), &sig)
}

type keyClass struct{ fido, ecdsa, rsa bool }

// classify is the one list of key types the package accepts, for verifySignature and for ParseKeys. Certificates and
// DSA are not on it.
func classify(keyType string) (keyClass, bool) {
	switch keyType {
	case ssh.KeyAlgoED25519:
		return keyClass{}, true
	case ssh.KeyAlgoSKED25519:
		return keyClass{fido: true}, true
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return keyClass{ecdsa: true}, true
	case ssh.KeyAlgoSKECDSA256:
		return keyClass{fido: true, ecdsa: true}, true
	case ssh.KeyAlgoRSA:
		return keyClass{rsa: true}, true
	default:
		return keyClass{}, false
	}
}

// maxRSABits is OpenSSH's largest RSA modulus.
const maxRSABits = 16384

func verifySignature(pk ssh.PublicKey, data []byte, sig *ssh.Signature) error {
	kind, ok := classify(pk.Type())
	if !ok {
		return fmt.Errorf("%w: key type %q", ErrSignatureAlgorithm, pk.Type())
	}
	skKey, ecdsaBlob := kind.fido, kind.ecdsa
	if kind.rsa {
		// OpenSSH refuses a modulus over 16384 bits, and Go has no cap, so a larger key could only cost CPU here: an
		// uploader whose list Prune checks chooses the key.
		if c, ok := pk.(ssh.CryptoPublicKey); ok {
			if r, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok && r.N.BitLen() > maxRSABits {
				return fmt.Errorf("%w: an RSA modulus of %d bits, over the %d OpenSSH accepts", ErrFormat, r.N.BitLen(), maxRSABits)
			}
		}
		if sig.Format != ssh.KeyAlgoRSASHA256 && sig.Format != ssh.KeyAlgoRSASHA512 {
			return fmt.Errorf("%w: RSA signature %q, want rsa-sha2-256 or rsa-sha2-512", ErrSignatureAlgorithm, clip(sig.Format))
		}
	} else if sig.Format != pk.Type() {
		return fmt.Errorf("%w: %q signature for a %q key", ErrSignatureAlgorithm, clip(sig.Format), pk.Type())
	}
	// OpenSSH refuses bytes after a signature, and the x/crypto parser would read them into Rest and ignore them.
	// Only a FIDO signature has a Rest.
	if !skKey && len(sig.Rest) != 0 {
		return fmt.Errorf("%w: %d bytes after the signature", ErrFormat, len(sig.Rest))
	}
	if skKey && len(sig.Rest) != skFieldsLen {
		return fmt.Errorf("%w: FIDO signature fields are %d bytes, want %d", ErrFormat, len(sig.Rest), skFieldsLen)
	}
	// x/crypto checks the flag too, but reports it as an unexported error that a caller cannot tell from a bad
	// signature, and the check belongs to this package's contract.
	if skKey && sig.Rest[0]&userPresence == 0 {
		return ErrUserPresence
	}
	if ecdsaBlob && !canonicalECDSABlob(sig.Blob) {
		return fmt.Errorf("%w: ECDSA signature is not two canonical mpints", ErrFormat)
	}
	if err := pk.Verify(data, sig); err != nil {
		return fmt.Errorf("%w: %w", ErrBadSignature, err)
	}
	return nil
}

// canonicalECDSABlob reports whether blob is exactly mpint r and mpint s, in minimal form and with nothing after them,
// which is all OpenSSH reads. The x/crypto parser would accept more.
func canonicalECDSABlob(blob []byte) bool {
	var rs struct{ R, S *big.Int }
	return ssh.Unmarshal(blob, &rs) == nil && bytes.Equal(ssh.Marshal(rs), blob)
}

// clip shortens text that came from a signature before it goes into an error, so a hostile signature cannot fill a log.
func clip(s string) string {
	const limit = 64
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}

// SignedID identifies what a key signed, never the signature bytes, because an ECDSA signature (r, s) has a twin (r,
// n-s) that verifies too; use it for replay and dedupe records. It must never key a verdict or a cache of acceptances,
// which a junk signature would then pass; key those on a hash of the whole signed object.
func SignedID(pk ssh.PublicKey, namespace string, msg []byte) string {
	h := sha256.New()
	mh := sha256.Sum256(msg)
	for _, x := range [][]byte{pk.Marshal(), []byte(namespace), mh[:]} {
		h.Write(appendString(nil, x))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ParseKeys parses public keys written as authorized_keys lines, one key per line. It refuses options, text after the
// key other than a comment, embedded newlines, a key type Verify never accepts, and a comment with a control character.
func ParseKeys(lines []string) ([]ssh.PublicKey, error) {
	out := make([]ssh.PublicKey, 0, len(lines))
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if strings.ContainsAny(l, "\r\n") {
			return nil, fmt.Errorf("%w: line %d has a line break", ErrKeyLine, i+1)
		}
		k, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrKeyLine, i+1, err)
		}
		if len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("%w: line %d has options or trailing text", ErrKeyLine, i+1)
		}
		if _, ok := classify(k.Type()); !ok {
			return nil, fmt.Errorf("%w: line %d is a %q key, which Verify never accepts", ErrKeyLine, i+1, clip(k.Type()))
		}
		if strings.IndexFunc(comment, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("%w: line %d has a control character in its comment", ErrKeyLine, i+1)
		}
		out = append(out, k)
	}
	return out, nil
}
