package krl

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

type part = func(*cryptobyte.Builder)

func file(parts ...part) []byte {
	var b cryptobyte.Builder
	addHeader(&b, 7, 9)
	for _, p := range parts {
		p(&b)
	}
	return b.BytesOrPanic()
}

func header(flags uint64, reserved, comment string) []byte {
	var b cryptobyte.Builder
	b.AddBytes([]byte(magic))
	b.AddUint32(formatVersion)
	b.AddUint64(7)
	b.AddUint64(9)
	b.AddUint64(flags)
	addString(&b, []byte(reserved))
	addString(&b, []byte(comment))
	return b.BytesOrPanic()
}

func certs(ca []byte, reserved string, subs ...part) part {
	return func(b *cryptobyte.Builder) {
		section(b, sectionCertificates, func(b *cryptobyte.Builder) {
			addString(b, ca)
			addString(b, []byte(reserved))
			for _, s := range subs {
				s(b)
			}
		})
	}
}

func sub(kind uint8, raw ...[]byte) part {
	return func(b *cryptobyte.Builder) {
		section(b, kind, func(b *cryptobyte.Builder) { b.AddBytes(bytes.Join(raw, nil)) })
	}
}

func u64(vs ...uint64) []byte {
	var b cryptobyte.Builder
	for _, v := range vs {
		b.AddUint64(v)
	}
	return b.BytesOrPanic()
}

func str(raw []byte) []byte {
	var b cryptobyte.Builder
	addString(&b, raw)
	return b.BytesOrPanic()
}

func TestParseRefusesWhatMarshalDoesNotWrite(t *testing.T) {
	ca := pub(1).Marshal()
	lo, hi := HashOf(pub(2)), HashOf(pub(3))
	if compareHashes(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	good := file(certs(ca, "", sub(certSerialList, u64(5))), sub(sectionFingerprintSHA256, str(lo[:]), str(hi[:])))
	patched := func(at int, b byte) []byte {
		out := bytes.Clone(good)
		out[at] = b
		return out
	}
	wide := append([]byte{0x01}, make([]byte, MaxBitmapSpan/8)...)
	past := make([]byte, maxFile+1)
	copy(past, good)
	for _, row := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"the list that the other rows break", good, true},
		{"a file past OpenSSH's buffer", past, false},
		{"another magic", patched(0, 'X'), false},
		{"format version 2", patched(len(magic)+3, 2), false},
		{"a header cut short", good[:20], false},
		{"flags in the header", header(1, "", ""), false},
		{"a comment in the header", header(0, "", "c"), false},
		{"an explicit key section, a kind that Marshal does not write", file(sub(2, str(pub(2).Marshal()))), false},
		{"an empty section", file(sub(sectionFingerprintSHA256)), false},
		{"a section cut short", append(bytes.Clone(good), sectionFingerprintSHA256, 0, 0, 0, 9, 1), false},
		{"a key hash of 31 bytes", file(sub(sectionFingerprintSHA256, str(lo[:31]))), false},
		{"key hashes out of order", file(sub(sectionFingerprintSHA256, str(hi[:]), str(lo[:]))), false},
		{"a certificate section for every CA", file(certs(nil, "", sub(certSerialList, u64(5)))), false},
		{"a certificate section with reserved bytes", file(certs(ca, "r", sub(certSerialList, u64(5)))), false},
		{"a certificate extension", file(certs(ca, "", sub(0x39, str([]byte("x")), []byte{0}, str(nil)))), false},
		{"a serial list cut short", file(certs(ca, "", sub(certSerialList, u64(5)[:7]))), false},
		{"a serial range of 3 serials", file(certs(ca, "", sub(certSerialRange, u64(1, 2, 3)))), false},
		{"a bitmap with no offset", file(certs(ca, "", sub(certSerialBitmap, []byte{1, 2}))), false},
		{"a bitmap with bytes after it", file(certs(ca, "", sub(certSerialBitmap, u64(1), str([]byte{1}), []byte{0}))), false},
		{"a negative bitmap", file(certs(ca, "", sub(certSerialBitmap, u64(1), str([]byte{0x80})))), false},
		{"a bitmap with a needless 0 byte", file(certs(ca, "", sub(certSerialBitmap, u64(1), str([]byte{0, 1})))), false},
		{"a bitmap of no serials", file(certs(ca, "", sub(certSerialBitmap, u64(1), str(nil)))), false},
		{"a bitmap that spans 16,385 serials", file(certs(ca, "", sub(certSerialBitmap, u64(1), str(wide)))), false},
		{"a bitmap whose serials pass 2^64-1", file(certs(ca, "", sub(certSerialBitmap, u64(math.MaxUint64), str([]byte{2})))), false},
		{"a key ID cut short", file(certs(ca, "", sub(certKeyID, []byte{0, 0, 0, 5, 'a'}))), false},
		{"a CA key that does not parse", file(certs([]byte("junk"), "", sub(certSerialList, u64(5)))), false},
		{"serial 0, which OpenSSH refuses to read", file(certs(ca, "", sub(certSerialList, u64(0)))), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := Parse(row.data); (err == nil) != row.ok || err != nil && !errors.Is(err, ErrFormat) {
				want := "ErrFormat"
				if row.ok {
					want = "no error"
				}
				t.Errorf("Parse = %v; want %s", err, want)
			}
		})
	}
}
