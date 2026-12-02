package names

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"math/bits"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// ErrKey is a key line that is not exactly 1 public key, or a key that a document holds in 2 roles. pkg/bundle
// re-exports it, so that one value is the error of both.
var ErrKey = errors.New("names: bad key")

// MaxKeyLine is the longest key line, comment included, which leaves at least 250 bytes for a comment after an RSA 4096
// key. It bounds the cost of a document's 2,100 key lines, since ParseAuthorizedKey copies the line and again the
// comment.
const MaxKeyLine = 1024

// KeyLine parses line as exactly 1 public key of a [KeyType] type, with no options or trailing text, held to [KeyText]
// and spelled as [OneSpelling] describes, and a refusal wraps [ErrKey]. A certificate is refused, since the same key
// would otherwise sit in 2 roles under 2 names. The KeyText check is what refuses "junk\n<key>", which
// ParseAuthorizedKey skips to the key.
func KeyLine(line string) (ssh.PublicKey, error) {
	if len(line) > MaxKeyLine {
		return nil, canon.Refuse(ErrKey, "a key line of %d bytes, over the %d a key line may have", len(line), MaxKeyLine)
	}
	k, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	switch {
	case err != nil:
		return nil, canon.Refuse(ErrKey, "%s is not a public key", canon.Quote([]byte(line)))
	case len(options) != 0:
		return nil, canon.Refuse(ErrKey, "the key line %s has options", canon.Quote([]byte(line)))
	case len(bytes.TrimSpace(rest)) != 0:
		return nil, canon.Refuse(ErrKey, "the key line %s has text after the key", canon.Quote([]byte(line)))
	}
	if _, isCert := k.(*ssh.Certificate); isCert {
		return nil, canon.Refuse(ErrKey, "%s is a certificate, not a key", canon.Quote([]byte(line)))
	}
	if err := KeyType(k); err != nil {
		return nil, err
	}
	if !KeyText(line) {
		return nil, canon.Refuse(ErrKey, "the key line %s has a character that is not printable ASCII, or a quote or a comma", canon.Quote([]byte(line)))
	}
	if err := OneSpelling(line, k); err != nil {
		return nil, err
	}
	return k, nil
}

// SameKey is whether the key lines a and b hold the same key, by wire form. A line that is no key is the same as nothing,
// itself included.
func SameKey(a, b string) bool {
	ka, err := KeyLine(a)
	if err != nil {
		return false
	}
	kb, err := KeyLine(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ka.Marshal(), kb.Marshal())
}

func LineIsKey(line string, k ssh.PublicKey) bool {
	return k != nil && SameKey(line, string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(k))))
}

// OneSpelling requires line, which parsed as k, to be written the way ssh.MarshalAuthorizedKey writes it, since a decoder
// written from the format would refuse the other spellings that ParseAuthorizedKey takes. A refusal wraps [ErrKey]. It
// must run after [KeyText] and [KeyType], whose checks of printable ASCII and a positive RSA modulus it assumes.
func OneSpelling(line string, k ssh.PublicKey) error {
	typ := k.Type()
	refuse := func() error {
		return canon.Refuse(ErrKey, "the key line %s is not spelled as %s, 1 space and the base64 of the key, with at most 1 space and a comment with no space at either end", canon.Quote([]byte(line)), canon.Quote([]byte(typ)))
	}
	rest, ok := strings.CutPrefix(line, typ+" ")
	if !ok {
		return refuse()
	}
	field, comment, hasComment := strings.Cut(rest, " ")
	if hasComment && (comment == "" || comment[0] == ' ' || comment[len(comment)-1] == ' ') {
		return refuse()
	}
	if _, isCert := k.(*ssh.Certificate); isCert {
		if field != base64.StdEncoding.EncodeToString(k.Marshal()) {
			return refuse()
		}
		return nil
	}
	size, ok := strictBase64Len(field)
	if !ok || (typ == ssh.KeyAlgoRSA && size != rsaWireLen(k)) {
		return refuse()
	}
	return nil
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// strictBase64Len returns the length of the bytes that s decodes to, and whether s is the canonical padded base64 of
// them. It assumes that the characters are in the alphabet, which the parse that came before it held them to.
func strictBase64Len(s string) (int, bool) {
	body := strings.TrimRight(s, "=")
	pad := len(s) - len(body)
	if len(s) == 0 || len(s)%4 != 0 || pad > 2 || strings.ContainsRune(body, '=') {
		return 0, false
	}
	last := strings.IndexByte(base64Alphabet, body[len(body)-1])
	if last < 0 || (pad == 2 && last&0x0f != 0) || (pad == 1 && last&0x03 != 0) {
		return 0, false
	}
	return len(s)/4*3 - pad, true
}

func rsaWireLen(k ssh.PublicKey) int {
	pub, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return -1
	}
	key, ok := pub.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return -1
	}
	return 4 + len(ssh.KeyAlgoRSA) + 4 + bits.Len(uint(key.E))/8 + 1 + 4 + key.N.BitLen()/8 + 1
}

// minRSABits is the smallest RSA modulus a key line may have. OpenSSH refuses a smaller one at load, and 1 such key in a
// KRL or a keys file would stop the host from loading the file.
const minRSABits = 2048

// KeyType holds k to the types that every sshd the host runs loads, an ECDSA point to [ecdsaPoint] and a FIDO
// application to [fidoApplication], since a key that OpenSSH cannot load would break its file. An RSA modulus must be
// positive: -M would be a second key of the secret of M with its own ID.
func KeyType(k ssh.PublicKey) error {
	switch k.Type() {
	case ssh.KeyAlgoED25519:
		return nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return ecdsaPoint(k)
	case ssh.KeyAlgoSKED25519:
		return fidoApplication(k)
	case ssh.KeyAlgoSKECDSA256:
		if err := ecdsaPoint(k); err != nil {
			return err
		}
		return fidoApplication(k)
	case ssh.KeyAlgoRSA:
		pub, ok := k.(ssh.CryptoPublicKey)
		if !ok {
			return canon.Refuse(ErrKey, "an RSA key of a size that cannot be read")
		}
		key, ok := pub.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return canon.Refuse(ErrKey, "an RSA key of a size that cannot be read")
		}
		if key.N.Sign() <= 0 {
			return canon.Refuse(ErrKey, "an RSA key whose modulus is not positive")
		}
		if bits := key.N.BitLen(); bits < minRSABits {
			return canon.Refuse(ErrKey, "an RSA key of %d bits, under the %d that a key may have", bits, minRSABits)
		}
		return nil
	}
	return canon.Refuse(ErrKey, "a key of type %s, which is not one of the types that a key line may have", canon.Quote([]byte(k.Type())))
}

// ecdsaPoint holds an ECDSA point to the checks that sshd in OpenSSH 10.2 and earlier makes at load, past what x/crypto
// checks. Such an sshd refuses any other point, so 1 such key would stop the host from loading the file it is written
// into.
func ecdsaPoint(k ssh.PublicKey) error {
	pub, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return canon.Refuse(ErrKey, "an ECDSA key whose point cannot be read")
	}
	key, ok := pub.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return canon.Refuse(ErrKey, "an ECDSA key whose point cannot be read")
	}
	point, err := key.Bytes()
	if err != nil || len(point) < 3 || len(point)%2 != 1 {
		return canon.Refuse(ErrKey, "an ECDSA key whose point cannot be read")
	}
	order := key.Curve.Params().N
	limit := new(big.Int).Sub(order, big.NewInt(1))
	size := (len(point) - 1) / 2
	for _, raw := range [][]byte{point[1 : 1+size], point[1+size:]} {
		c := new(big.Int).SetBytes(raw)
		if c.BitLen() <= order.BitLen()/2 || c.Cmp(limit) >= 0 {
			return canon.Refuse(ErrKey, "an ECDSA key whose point has a coordinate that OpenSSH refuses")
		}
	}
	return nil
}

// FIDOWire is the wire form of a FIDO key after its type: the curve name, which an sk-ed25519 key does not have, the
// public point, and the application string.
type FIDOWire struct {
	Curve       string
	Point       []byte
	Application string
}

// ReadFIDO reads the wire form of the FIDO key k. It is false for any other type, and for a wire form that does not
// read back.
func ReadFIDO(k ssh.PublicKey) (FIDOWire, bool) {
	switch k.Type() {
	case ssh.KeyAlgoSKED25519:
		var w struct {
			Name        string
			Point       []byte
			Application string
		}
		if ssh.Unmarshal(k.Marshal(), &w) != nil {
			return FIDOWire{}, false
		}
		return FIDOWire{Point: w.Point, Application: w.Application}, true
	case ssh.KeyAlgoSKECDSA256:
		var w struct {
			Name, Curve string
			Point       []byte
			Application string
		}
		if ssh.Unmarshal(k.Marshal(), &w) != nil {
			return FIDOWire{}, false
		}
		return FIDOWire{Curve: w.Curve, Point: w.Point, Application: w.Application}, true
	}
	return FIDOWire{}, false
}

// fidoApplication refuses a FIDO key whose application string holds a NUL byte. sshd reads the application as a C
// string, so such a key would break the file it is written into or make a KRL hash a different key than the line names.
func fidoApplication(k ssh.PublicKey) error {
	w, ok := ReadFIDO(k)
	if !ok {
		return canon.Refuse(ErrKey, "a FIDO key whose wire form cannot be read again")
	}
	if strings.IndexByte(w.Application, 0) >= 0 {
		return canon.Refuse(ErrKey, "a FIDO key whose application %s holds a NUL byte", canon.Quote([]byte(w.Application)))
	}
	return nil
}
