package policydoc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func skPoint(n int) []byte {
	scalar := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess policydoc test FIDO key "), uint32(n))) //nolint:gosec // n is a small test number
	k, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func skKeyN(n int) ssh.PublicKey {
	wire := ssh.Marshal(struct {
		Type, Curve string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", skPoint(n), "ssh:"})
	pub, err := ssh.ParsePublicKey(wire)
	if err != nil {
		panic(err)
	}
	return pub
}

func twinKeyN(n int) ssh.PublicKey {
	wire := ssh.Marshal(struct {
		Type, Curve string
		Point       []byte
	}{ssh.KeyAlgoECDSA256, "nistp256", skPoint(n)})
	pub, err := ssh.ParsePublicKey(wire)
	if err != nil {
		panic(err)
	}
	return pub
}

func lineOf(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

type handleParts struct {
	file handleFile
	opts bcryptOpts
	rest []byte
}

func goodParts(pub ssh.PublicKey) handleParts {
	return handleParts{
		file: handleFile{Cipher: handleCipher, KDF: handleKDF, NumKeys: 1, PublicKey: pub.Marshal(), Encrypted: bytes.Repeat([]byte{0xA5}, 256)},
		opts: bcryptOpts{Salt: bytes.Repeat([]byte{0x5A}, handleSaltLen), Rounds: 100},
	}
}

func (p handleParts) bytes() []byte {
	p.file.KDFOpts = string(ssh.Marshal(p.opts))
	return append(append([]byte(handleMagic), ssh.Marshal(p.file)...), p.rest...)
}

func baseHandleDoc() HandleDoc {
	pub := skKeyN(1)
	return HandleDoc{Handle: handleText(goodParts(pub).bytes()), Key: lineOf(pub), Label: "backup-1", Tenant: tenantA, TS: 1_700_000_000}
}

func baseHandleHead() Doc {
	head := baseDoc()
	head.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: lineOf(skKeyN(1)), Label: "backup-1", Kind: "sk"})
	return head
}

func encodedHandleDoc(t testing.TB, d HandleDoc) []byte {
	t.Helper()
	raw, err := canon.Encode(&d)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func skEd25519Key() ssh.PublicKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	wire := ssh.Marshal(struct {
		Type        string
		Pub         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, priv[ed25519.SeedSize:], "ssh:"})
	pub, err := ssh.ParsePublicKey(wire)
	if err != nil {
		panic(err)
	}
	return pub
}

func TestDecodeHandleDocRefusesADocumentThatBreaksARule(t *testing.T) {
	edKey := skEd25519Key()
	for _, row := range []struct {
		name string
		edit func(*HandleDoc)
		want error
	}{
		{"a tenant that is a host name", func(d *HandleDoc) { d.Tenant = "a1.example.test" }, ErrName},
		{"a label that is no account name", func(d *HandleDoc) { d.Label = "-o" }, ErrName},
		{"an sk-ed25519 key with a file that holds that key", func(d *HandleDoc) {
			d.Key, d.Handle = lineOf(edKey), handleText(goodParts(edKey).bytes())
		}, ErrKey},
		{"a handle of another FIDO key than the key", func(d *HandleDoc) { d.Key = lineOf(skKeyN(2)) }, ErrKey},
		{"a handle re-wrapped at 64 columns", func(d *HandleDoc) {
			file, err := handleFileBytes(d.Handle)
			if err != nil {
				t.Fatal(err)
			}
			d.Handle = string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: file}))
		}, ErrInvalid},
		{"a file without the magic of an OpenSSH key file", func(d *HandleDoc) {
			d.Handle = handleText(goodParts(skKeyN(1)).bytes()[len(handleMagic):])
		}, ErrInvalid},
		{"a file with the cipher none and the derivation bcrypt", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.file.Cipher = "none"
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
		{"a file with 2 keys", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.file.NumKeys = 2
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
		{"a file with 15 rounds, 1 under the floor", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.opts.Rounds = 15
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
		{"a file with a salt of 15 bytes", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.opts.Salt = p.opts.Salt[:handleSaltLen-1]
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
		{"an encrypted section that is no multiple of 16", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.file.Encrypted = p.file.Encrypted[:len(p.file.Encrypted)-1]
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
		{"a byte after the encrypted section", func(d *HandleDoc) {
			p := goodParts(skKeyN(1))
			p.rest = []byte{0}
			d.Handle = handleText(p.bytes())
		}, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseHandleDoc()
			row.edit(&d)
			if _, err := DecodeHandleDoc(encodedHandleDoc(t, d)); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
	if _, err := DecodeHandleDoc(append(encodedHandleDoc(t, baseHandleDoc()), strings.Repeat(" ", MaxHandleDoc)...)); !errors.Is(err, ErrLimit) {
		t.Errorf("a document over the cap: got %v, want ErrLimit", err)
	}
	d := baseHandleDoc()
	p := goodParts(skKeyN(1))
	p.opts.Rounds = 16
	d.Handle = handleText(p.bytes())
	if _, err := DecodeHandleDoc(encodedHandleDoc(t, d)); err != nil {
		t.Errorf("a file at the floor of 16 rounds: %v", err)
	}
}

func TestEncodeHandleDocRefusesADocumentThatBreaksARule(t *testing.T) {
	d := baseHandleDoc()
	raw, err := EncodeHandleDoc(d)
	if err != nil || !bytes.Equal(raw, encodedHandleDoc(t, d)) {
		t.Fatalf("a legal document: got %q and %v, want its canonical bytes", raw, err)
	}
	d.Label = "-o"
	if _, err := EncodeHandleDoc(d); !errors.Is(err, ErrName) {
		t.Errorf("a bad label: got %v, want ErrName", err)
	}
}

func largestHandleDoc(t testing.TB) HandleDoc {
	t.Helper()
	pub := skKeyN(1)
	line := lineOf(pub)
	d := HandleDoc{
		Key: line + " " + strings.Repeat(`\`, names.MaxKeyLine-len(line)-1), Label: strings.Repeat("a", 32),
		Tenant: tenantA, TS: canon.MaxSafeInt,
	}
	var largest HandleDoc
	for size := handleBlock; ; size += handleBlock {
		p := goodParts(pub)
		p.file.Encrypted = bytes.Repeat([]byte{0xA5}, size)
		d.Handle = handleText(p.bytes())
		if _, err := DecodeHandleDoc(encodedHandleDoc(t, d)); err != nil {
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("a handle of %d bytes: %v", size, err)
			}
			return largest
		}
		largest = d
	}
}

func TestTheLargestHandleDocFitsItsCap(t *testing.T) {
	raw := encodedHandleDoc(t, largestHandleDoc(t))
	var d HandleDoc
	charged, err := canon.Decode(raw, handleDocLimits, &d)
	if err != nil {
		t.Fatalf("decode of the largest legal document: %v", err)
	}
	if err := d.validate(); err != nil {
		t.Fatalf("the largest document breaks a rule: %v", err)
	}
	t.Logf("the largest handle document is %d bytes, its cap is %d, and it is charged %d of %d", len(raw), MaxHandleDoc, charged, handleDocLimits.MaxHeld)
	if len(raw) > MaxHandleDoc || MaxHandleDoc >= 2*len(raw) || charged > handleDocLimits.MaxHeld*3/4 {
		t.Errorf("the largest document is %d bytes and the cap is %d, which must be at least that and under twice that, and it is charged %d", len(raw), MaxHandleDoc, charged)
	}
}

func TestVerifyHandleDocAcceptsOneSignatureByAnyAdminKeyAndNoOther(t *testing.T) {
	v := newVerifier(t)
	admins := []ssh.PublicKey{signerN(1).PublicKey(), signerN(2).PublicKey()}
	raw := encodedHandleDoc(t, baseHandleDoc())
	for _, row := range []struct {
		name      string
		signer    ssh.Signer
		namespace string
		want      error
	}{
		{"the second admin key", signerN(2), HandleNamespace, nil},
		{"a key that is not an admin key", signerN(9), HandleNamespace, sshsig.ErrUntrustedKey},
		{"an admin key in the key list namespace", signerN(1), KeyListNamespace, sshsig.ErrNamespace},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(row.signer, row.namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyHandleDoc(t.Context(), v, admins, raw, sig)
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if err == nil && got != baseHandleDoc() {
				t.Errorf("got %+v, want %+v", got, baseHandleDoc())
			}
		})
	}
}

func TestVerifyHandleDocRefusesAPayloadOverTheCapBeforeTheVerifierIsAsked(t *testing.T) {
	gate := &refusingVerifier{}
	admins := []ssh.PublicKey{signerN(1).PublicKey()}
	if _, err := VerifyHandleDoc(t.Context(), gate, admins, make([]byte, MaxHandleDoc+1), nil); !errors.Is(err, ErrLimit) || gate.calls != 0 {
		t.Errorf("got %v after %d calls of the verifier, want ErrLimit after none", err, gate.calls)
	}
}

func TestCheckHandleForNamesTheExactAdminKeyOfTheHead(t *testing.T) {
	withAdmin := func(label string, pub ssh.PublicKey) Doc {
		head := baseHandleHead()
		head.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: lineOf(pub), Label: label, Kind: "sk"})
		return head
	}
	for _, row := range []struct {
		name string
		head Doc
		edit func(*HandleDoc)
		want error
	}{
		{"the admin key of the document", baseHandleHead(), func(*HandleDoc) {}, nil},
		{"another tenant", baseHandleHead(), func(d *HandleDoc) { d.Tenant = tenantB }, ErrScope},
		{"a label that names another admin key", baseHandleHead(), func(d *HandleDoc) { d.Label = "laptop" }, ErrScope},
		{"a label that no admin key has", baseHandleHead(), func(d *HandleDoc) { d.Label = "backup-2" }, ErrScope},
		{"an admin key that is the plain twin of the key", withAdmin("backup-1", twinKeyN(1)), func(*HandleDoc) {}, ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseHandleDoc()
			row.edit(&d)
			if err := CheckHandleFor(row.head, d); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestCheckHandleReplacesHoldsTheFloorAndTheClockWindowOfAHandleDocument(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	at := func(ts uint64) HandleDoc { d := baseHandleDoc(); d.TS = ts; return d }
	held := at(1_699_999_000)
	floor := held.TS
	other := held
	other.Label = "backup-2"
	for _, row := range []struct {
		name      string
		floor     *uint64
		held      *HandleDoc
		next      HandleDoc
		duplicate bool
		want      error
	}{
		{"a newer document", &floor, &held, at(floor + 1), false, nil},
		{"the same document again", &floor, &held, held, true, nil},
		{"the same ts with another label", &floor, &held, other, false, ErrNotNewer},
		{"an older document", &floor, &held, at(floor - 1), false, ErrNotNewer},
		{"an invalidated document sent again", &floor, nil, held, false, ErrNotNewer},
		{"a ts at the end of the window", nil, nil, at(1_700_000_600), false, nil},
		{"a ts 1 second past the window", nil, nil, at(1_700_000_601), false, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			duplicate, err := CheckHandleReplaces(row.floor, row.held, row.next, now)
			if !errors.Is(err, row.want) || duplicate != row.duplicate {
				t.Errorf("got duplicate %t and %v, want %t and %v", duplicate, err, row.duplicate, row.want)
			}
		})
	}
}
