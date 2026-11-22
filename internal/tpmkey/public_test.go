package tpmkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func signingKey(t testing.TB, mod func(*tpm2.TPMTPublic)) tpm2.TPM2BPublic {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub := signTemplate
	pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: pt[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: pt[33:]},
	})
	if mod != nil {
		mod(&pub)
	}
	return tpm2.New2B(pub)
}

func eccParams(curve tpm2.TPMECCCurve, scheme, hash tpm2.TPMAlgID) tpm2.TPMUPublicParms {
	return tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  scheme,
			Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeECDSA{HashAlg: hash}),
		},
		CurveID: curve,
	})
}

// A public area that the chip did not make from signTemplate must be refused, because a key imported from outside loads
// under the storage key just as well and its private half is known outside.
func TestPublicOfRefusesAPublicAreaThatIsNotSignTemplates(t *testing.T) {
	if _, err := publicOf(signingKey(t, nil)); err != nil {
		t.Fatalf("the public area of a key made from signTemplate is refused: %v", err)
	}
	rows := []struct {
		name string
		mod  func(*tpm2.TPMTPublic)
	}{
		{"another name algorithm", func(p *tpm2.TPMTPublic) { p.NameAlg = tpm2.TPMAlgSHA1 }},
		{"another curve", func(p *tpm2.TPMTPublic) {
			p.Parameters = eccParams(tpm2.TPMECCNistP384, tpm2.TPMAlgECDSA, tpm2.TPMAlgSHA256)
		}},
		{"another scheme hash", func(p *tpm2.TPMTPublic) {
			p.Parameters = eccParams(tpm2.TPMECCNistP256, tpm2.TPMAlgECDSA, tpm2.TPMAlgSHA384)
		}},
		{"a scheme that is not ECDSA", func(p *tpm2.TPMTPublic) {
			p.Parameters = eccParams(tpm2.TPMECCNistP256, tpm2.TPMAlgNull, tpm2.TPMAlgSHA256)
		}},
		{"a key that can leave the chip", func(p *tpm2.TPMTPublic) { p.ObjectAttributes.FixedTPM = false }},
		{"a key that can move to another parent", func(p *tpm2.TPMTPublic) { p.ObjectAttributes.FixedParent = false }},
		{"a key whose private half the caller chose", func(p *tpm2.TPMTPublic) { p.ObjectAttributes.SensitiveDataOrigin = false }},
		{"a key that does not sign", func(p *tpm2.TPMTPublic) { p.ObjectAttributes.SignEncrypt = false }},
		{"a key that decrypts", func(p *tpm2.TPMTPublic) { p.ObjectAttributes.Decrypt = true }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if _, err := publicOf(signingKey(t, r.mod)); err == nil {
				t.Fatal("publicOf accepted it")
			}
		})
	}
}

// ParseBlob meets bytes that anyone with the CA user's file could write, so none may panic, and what it accepts it
// writes back as it was read.
func FuzzParseBlobAndPublicArea(f *testing.F) {
	pub := tpm2.Marshal(signingKey(f, nil))
	good, err := Blob{Public: pub, Private: tpm2.Marshal(tpm2.TPM2BPrivate{Buffer: []byte("wrapped")})}.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(append([]byte{9}, good[1:]...))
	f.Add(good[:len(good)-1])
	f.Add(append(bytes.Clone(good), 0))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ParseBlob(raw)
		if err != nil {
			if !errors.Is(err, ErrBlob) {
				t.Fatalf("ParseBlob = %v, want ErrBlob", err)
			}
			return
		}
		if again, err := b.Marshal(); err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("ParseBlob accepted %x, which Marshal writes back as %x, %v", raw, again, err)
		}
		if p, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public); err == nil {
			_, _ = publicOf(*p)
		}
		_, _ = tpm2.Unmarshal[tpm2.TPM2BPrivate](b.Private)
	})
}
