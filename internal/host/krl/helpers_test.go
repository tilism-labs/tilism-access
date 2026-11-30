package krl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"
)

func signer(n byte) ssh.Signer {
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s
}

func pub(n byte) ssh.PublicKey { return signer(n).PublicKey() }

func hashes(keys ...ssh.PublicKey) []KeyHash {
	out := make([]KeyHash, len(keys))
	for i, k := range keys {
		out[i] = HashOf(k)
	}
	return out
}

const skLine = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBOY9ixtGkV8UbpqS189vS9p/KkyFiGNyJl+QWvRfZPKAAAABHNzaDo="

func skKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(skLine))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecdsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rsaKey(t *testing.T, bits int) ssh.PublicKey {
	t.Helper()
	rsaKeys.Lock()
	defer rsaKeys.Unlock()
	if k, ok := rsaKeys.by[bits]; ok {
		return k
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaKeys.by[bits] = k
	return k
}

var rsaKeys = struct {
	sync.Mutex
	by map[int]ssh.PublicKey
}{by: map[int]ssh.PublicKey{}}

func certificate(t *testing.T, ca ssh.Signer, serial uint64, id string) *ssh.Certificate {
	t.Helper()
	return certificateOf(t, ca, pub(200), serial, id)
}

func certificateOf(t *testing.T, ca ssh.Signer, key ssh.PublicKey, serial uint64, id string) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{
		Key: key, Serial: serial, CertType: ssh.UserCert, KeyId: id,
		ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity,
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

func alternating(first, n uint64) []Range {
	rs := make([]Range, n)
	for i := range rs {
		s := first + 2*uint64(i)
		rs[i] = Range{s, s}
	}
	return rs
}

func spanning(n uint64) []Range {
	rs := alternating(1, (n+1)/2)
	if n%2 == 0 {
		rs = append(rs, Range{n, n})
	}
	return rs
}

func sections(t *testing.T, data []byte) (top, subs []uint8) {
	t.Helper()
	var b cryptobyte.Builder
	addHeader(&b, 0, 0)
	s := cryptobyte.String(data[len(b.BytesOrPanic()):])
	for !s.Empty() {
		kind, body, err := readSection(&s)
		if err != nil {
			t.Fatal(err)
		}
		top = append(top, kind)
		if kind != sectionCertificates {
			continue
		}
		if _, err := readKey(&body); err != nil || !readEmpty(&body) {
			t.Fatalf("a certificate section with no CA: %v", err)
		}
		for !body.Empty() {
			sub, _, err := readSection(&body)
			if err != nil {
				t.Fatal(err)
			}
			subs = append(subs, sub)
		}
	}
	return top, subs
}
