package names

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func line(pub ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) }

func edKey() ssh.PublicKey {
	seed := sha256.Sum256([]byte("tlmaccess names test key"))
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		panic(err)
	}
	return pub
}

func ecdsaLine(curve elliptic.Curve) string {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	p, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return line(p)
}

func fidoLine(name, curve string, point []byte) string {
	var wire []byte
	if curve == "" {
		wire = ssh.Marshal(struct {
			Name        string
			Point       []byte
			Application string
		}{name, point, "ssh:"})
	} else {
		wire = ssh.Marshal(struct {
			Name, Curve string
			Point       []byte
			Application string
		}{name, curve, point, "ssh:"})
	}
	k, err := ssh.ParsePublicKey(wire)
	if err != nil {
		panic(err)
	}
	return line(k)
}

func rsaLine(size int) string {
	modulus := make([]byte, 0, size)
	for block := 0; len(modulus) < size; block++ {
		h := sha256.Sum256([]byte("tlmaccess names test rsa key block " + string(rune('a'+block))))
		modulus = append(modulus, h[:]...)
	}
	modulus = modulus[:size]
	modulus[0] |= 0x80
	modulus[size-1] |= 1
	pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537})
	if err != nil {
		panic(err)
	}
	return line(pub)
}

type rsaWire struct {
	Name string
	E, N []byte
}

func rsaLineEdited(edit func(*rsaWire)) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rsaLine(256)))
	if err != nil {
		panic(err)
	}
	var w rsaWire
	if err := ssh.Unmarshal(k.Marshal(), &w); err != nil {
		panic(err)
	}
	edit(&w)
	return ssh.KeyAlgoRSA + " " + base64.StdEncoding.EncodeToString(ssh.Marshal(w))
}

func negated(mpint []byte) []byte {
	n := new(big.Int).SetBytes(mpint)
	return ssh.Marshal(struct{ N *big.Int }{n.Neg(n)})[4:]
}

func dssLine() string {
	one, two := big.NewInt(1), big.NewInt(2)
	wire := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", big.NewInt(23), big.NewInt(11), two, one})
	return "ssh-dss " + base64.StdEncoding.EncodeToString(wire)
}

func TestKeyLineHoldsAKeyToTheTypesOfOpenSSH(t *testing.T) {
	ed := edKey()
	var edPoint struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(ed.Marshal(), &edPoint); err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Pub, err := p256Key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name string
		line string
		want string
	}{
		{"an ed25519 key", line(ed), ""},
		{"a FIDO ed25519 key", fidoLine(ssh.KeyAlgoSKED25519, "", edPoint.Point), ""},
		{"an ECDSA P-256 key", ecdsaLine(elliptic.P256()), ""},
		{"an ECDSA P-384 key", ecdsaLine(elliptic.P384()), ""},
		{"an ECDSA P-521 key", ecdsaLine(elliptic.P521()), ""},
		{"a FIDO ECDSA P-256 key", fidoLine(ssh.KeyAlgoSKECDSA256, "nistp256", p256Pub.Bytes()), ""},
		{"an RSA key of 2,048 bits", rsaLine(256), ""},
		{"an RSA key of 2,040 bits", rsaLine(255), "of 2040 bits"},
		{"a DSA key, which the parser of x/crypto no longer reads", dssLine(), "not a public key"},
		{"an RSA key with a negative modulus", rsaLineEdited(func(w *rsaWire) { w.N = negated(w.N) }), "not positive"},
		{"an RSA key with a redundant zero in its modulus", rsaLineEdited(func(w *rsaWire) { w.N = append([]byte{0}, w.N...) }), "is not spelled"},
		{"an RSA key with a redundant zero in its exponent", rsaLineEdited(func(w *rsaWire) { w.E = append([]byte{0}, w.E...) }), "is not spelled"},
		{"a tab between the key and the comment", line(ed) + "\tc", "printable ASCII"},
		{"a comment that starts with a space", line(ed) + "  c", "is not spelled"},
		{"a comment that ends with a space", line(ed) + " c ", "is not spelled"},
		{"a comment with a space inside it", line(ed) + " a b", ""},
		{"a printable line of 1 byte over the cap", line(ed) + " " + strings.Repeat("c", MaxKeyLine-len(line(ed))), "over the 1024"},
		{"a printable line of exactly the cap", line(ed) + " " + strings.Repeat("c", MaxKeyLine-len(line(ed))-1), ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := KeyLine(row.line)
			if row.want == "" {
				if err != nil {
					t.Fatalf("KeyLine refused it: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrKey) || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("KeyLine = %v; want ErrKey with %q", err, row.want)
			}
		})
	}
}

func spelledLikeMarshalAuthorizedKey(line string, k ssh.PublicKey) bool {
	comment, ok := strings.CutPrefix(line, k.Type()+" "+base64.StdEncoding.EncodeToString(k.Marshal()))
	if !ok {
		return false
	}
	if comment == "" {
		return true
	}
	return len(comment) >= 2 && comment[0] == ' ' && comment[1] != ' ' && comment[len(comment)-1] != ' '
}

func TestOneSpellingAgreesWithTheLongWayOnEverySpellingOfAKey(t *testing.T) {
	var edPoint struct {
		Name  string
		Point []byte
	}
	if err := ssh.Unmarshal(edKey().Marshal(), &edPoint); err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Pub, err := p256Key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	withBits := func(l string) string {
		typ, rest, _ := strings.Cut(l, " ")
		b64, _, _ := strings.Cut(rest, " ")
		body := strings.TrimRight(b64, "=")
		return typ + " " + body[:len(body)-1] + string(base64Alphabet[strings.IndexByte(base64Alphabet, body[len(body)-1])^1]) + b64[len(body):]
	}
	var lines []string
	var respelled int
	for _, base := range []string{
		line(edKey()), ecdsaLine(elliptic.P256()), ecdsaLine(elliptic.P384()), ecdsaLine(elliptic.P521()), rsaLine(256), rsaLine(257),
		fidoLine(ssh.KeyAlgoSKED25519, "", edPoint.Point), fidoLine(ssh.KeyAlgoSKECDSA256, "nistp256", p256Pub.Bytes()),
		rsaLineEdited(func(w *rsaWire) { w.N = append([]byte{0}, w.N...) }),
		rsaLineEdited(func(w *rsaWire) { w.E = append([]byte{0}, w.E...) }),
	} {
		lines = append(lines, base, base+" c", base+" a b", base+"  c", base+" c ", base+" ", base+"  ", " "+base, strings.Replace(base, " ", "  ", 1))
		if strings.HasSuffix(strings.Fields(base)[1], "=") {
			lines = append(lines, withBits(base), withBits(base)+" c")
			respelled++
		}
	}
	if respelled < 4 {
		t.Fatalf("%d bases have unused bits to set, so the table tests the trailing bits too little", respelled)
	}
	var accepted int
	for _, l := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			t.Fatalf("%q does not parse, so the row tests nothing: %v", l, err)
		}
		want := spelledLikeMarshalAuthorizedKey(l, k)
		if got := OneSpelling(l, k) == nil; got != want {
			t.Errorf("OneSpelling(%q) is %v, and the long way says %v", l, got, want)
		}
		if want {
			accepted++
		}
	}
	if accepted < 5 || accepted == len(lines) {
		t.Errorf("%d of %d lines are spelled the 1 way, so the table does not hold both kinds", accepted, len(lines))
	}
}

type otherType struct{ ssh.PublicKey }

func (otherType) Type() string { return "ssh-dss" }

func TestKeyTypeRefusesATypeOutsideItsList(t *testing.T) {
	err := KeyType(otherType{edKey()})
	if err == nil || !errors.Is(err, ErrKey) || !strings.Contains(err.Error(), "type") {
		t.Fatalf("KeyType = %v; want ErrKey for the type", err)
	}
}

func TestSameKeyComparesWireFormsAndNeverEqualsANonKey(t *testing.T) {
	a, other := line(edKey()), ecdsaLine(elliptic.P256())
	tests := []struct {
		name string
		x, y string
		want bool
	}{
		{"the same key with another comment", a + " laptop", a + " phone", true},
		{"2 keys", a, other, false},
		{"a non-key and itself", "junk", "junk", false},
		{"a key and a non-key", a, "junk", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameKey(tc.x, tc.y); got != tc.want {
				t.Errorf("SameKey(%q, %q) = %v, want %v", tc.x, tc.y, got, tc.want)
			}
		})
	}
}
