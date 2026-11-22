package tpmkey_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
)

func create(t *testing.T, chip tpmkey.Chip) (*tpmkey.Key, tpmkey.Blob) {
	t.Helper()
	k, b, err := tpmkey.Create(t.Context(), chip)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Close() })
	return k, b
}

func TestKeyReloadedFromItsDiskFormSignsCertificatesThatVerify(t *testing.T) {
	chip := tpmtest.New()
	made, blob := create(t, chip)
	raw, err := blob.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := tpmkey.ParseBlob(raw)
	if err != nil {
		t.Fatal(err)
	}
	k, err := tpmkey.Load(t.Context(), chip, parsed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Close() })
	if !bytes.Equal(k.PublicKey().Marshal(), made.PublicKey().Marshal()) {
		t.Fatal("the reloaded key has another public half")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: userKey, CertType: ssh.UserCert, ValidPrincipals: []string{"ops@host.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, k); err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(auth ssh.PublicKey) bool {
		return bytes.Equal(auth.Marshal(), made.PublicKey().Marshal())
	}}
	if err := checker.CheckCert("ops@host.example", cert); err != nil {
		t.Fatalf("the certificate does not verify under the key's public half: %v", err)
	}
}

func TestLoadKeepsTheChipsRefusalReachable(t *testing.T) {
	_, blob := create(t, tpmtest.New())
	if _, err := tpmkey.Load(t.Context(), tpmtest.New(), blob); !errors.Is(err, tpmkey.ErrLoad) {
		t.Fatalf("Load of a blob made by another TPM = %v, want ErrLoad", err)
	}
}

func TestParseBlobRefusesWhatMarshalDidNotWrite(t *testing.T) {
	_, blob := create(t, tpmtest.New())
	good, err := blob.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"an unknown version", append([]byte{9}, good[1:]...)},
		{"cut inside the public half", good[:10]},
		{"cut inside the private half", good[:len(good)-1]},
		{"no private half", good[:3+len(blob.Public)]},
		{"bytes after the private half", append(slices.Clone(good), 0)},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if _, err := tpmkey.ParseBlob(r.raw); !errors.Is(err, tpmkey.ErrBlob) {
				t.Fatalf("ParseBlob = %v, want ErrBlob", err)
			}
		})
	}
}

func TestKeySignsOneCallAtATime(t *testing.T) {
	var inFlight, overlaps atomic.Int32
	chip := tpmtest.New()
	chip.OnSign = func() {
		if inFlight.Add(1) > 1 {
			overlaps.Add(1)
		}
		time.Sleep(time.Millisecond)
		inFlight.Add(-1)
	}
	k, _ := create(t, chip)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := k.Sign(rand.Reader, []byte("data")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := overlaps.Load(); n != 0 {
		t.Fatalf("%d sign calls overlapped in the chip", n)
	}
}

type countingChip struct {
	tpmkey.Chip
	calls int
}

func (c *countingChip) Create() (tpmkey.Blob, error) { c.calls++; return c.Chip.Create() }
func (c *countingChip) Load(b tpmkey.Blob) (tpmkey.Handle, error) {
	c.calls++
	return c.Chip.Load(b)
}

func TestCreateAndLoadDoNotTouchTheChipAfterTheContextEnds(t *testing.T) {
	chip := &countingChip{Chip: tpmtest.New()}
	_, blob := create(t, chip)
	chip.calls = 0
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := tpmkey.Create(ctx, chip); !errors.Is(err, context.Canceled) {
		t.Errorf("Create = %v, want context.Canceled", err)
	}
	if _, err := tpmkey.Load(ctx, chip, blob); !errors.Is(err, context.Canceled) {
		t.Errorf("Load = %v, want context.Canceled", err)
	}
	if chip.calls != 0 {
		t.Fatalf("the chip was called %d times", chip.calls)
	}
}

func ekCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example EK CA", Organization: []string{"Example TPM Vendor"}}}
	ek := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ek, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var cert, tbs, version cryptobyte.String
	s := cryptobyte.String(der)
	if !s.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&version, cbasn1.Tag(0).Constructed().ContextSpecific()) || !tbs.SkipASN1(cbasn1.INTEGER) {
		t.Fatal("cannot take the certificate apart")
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(version)
			b.AddASN1Int64(-1)
			b.AddBytes(tbs)
		})
		b.AddBytes(cert)
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(out); err == nil {
		t.Fatal("crypto/x509 parses a certificate with serial -1, so this fixture shows nothing")
	}
	return out
}

func TestEKIssuerReadsACertificateWithANegativeSerialAndRefusesWhatIsNoCertificate(t *testing.T) {
	got, err := tpmkey.EKIssuer(ekCertificate(t))
	if err != nil || got != "CN=Example EK CA,O=Example TPM Vendor" {
		t.Fatalf("EKIssuer = %q, %v; want the issuer's name", got, err)
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1Int64(1)
			b.AddASN1(cbasn1.SEQUENCE, func(*cryptobyte.Builder) {})
			b.AddASN1(cbasn1.SEQUENCE, func(*cryptobyte.Builder) {})
		})
	})
	emptyIssuer, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"an empty sequence": {0x30, 0x00}, "an empty issuer": emptyIssuer} {
		if got, err := tpmkey.EKIssuer(der); !errors.Is(err, tpmkey.ErrEKCertificate) || got != "" {
			t.Errorf("EKIssuer(%s) = %q, %v; want ErrEKCertificate", name, got, err)
		}
	}
}

// The fake holds to what Hardware returns: no certificate is ErrNoEKCertificate, and an empty one, one over the cap or
// one that is no whole DER SEQUENCE is ErrEKCertificate, never a shape that no chip produces.
func TestFakeChipReturnsOnlyWhatHardwareCould(t *testing.T) {
	for _, c := range []struct {
		name string
		ek   []byte
		want error
	}{
		{"no certificate", nil, tpmkey.ErrNoEKCertificate},
		{"an empty certificate", []byte{}, tpmkey.ErrEKCertificate},
		{"a certificate over the cap", make([]byte, tpmkey.MaxEKCertificate+1), tpmkey.ErrEKCertificate},
		{"bytes that are no SEQUENCE", []byte{1, 2, 3}, tpmkey.ErrEKCertificate},
		{"a certificate", []byte{0x30, 0x03, 1, 2, 3}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			chip := tpmtest.New()
			chip.EK = c.ek
			cert, err := chip.EKCertificate()
			if !errors.Is(err, c.want) || (c.want == nil && !bytes.Equal(cert, c.ek)) || (c.want != nil && cert != nil) {
				t.Fatalf("EKCertificate = %v, %v; want %v", cert, err, c.want)
			}
		})
	}
}
