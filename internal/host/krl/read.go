package krl

import (
	"crypto/sha256"
	"math"
	"math/bits"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// maxFile is the most bytes that OpenSSH holds in 1 buffer, so the largest KRL file that sshd loads.
const maxFile = 0x8000000

// Parse reads a list that [Marshal] wrote and returns it in its [List.Canonical] form. It refuses as [ErrFormat] all else
// that a file may hold, including all that OpenSSH's reader refuses, and is stricter than OpenSSH where Marshal never writes
// what OpenSSH would take, so a refusal fails closed.
func Parse(data []byte) (List, error) {
	if len(data) > maxFile {
		return List{}, canon.Refuse(ErrFormat, "a list of %d bytes, past the %d that OpenSSH reads into a buffer", len(data), maxFile)
	}
	s := cryptobyte.String(data)
	var l List
	var head []byte
	var format uint32
	var flags uint64
	if !s.ReadBytes(&head, len(magic)) || string(head) != magic {
		return List{}, canon.Refuse(ErrFormat, "the file does not start with the KRL magic")
	}
	if !s.ReadUint32(&format) || format != formatVersion {
		return List{}, canon.Refuse(ErrFormat, "the format version is not %d", formatVersion)
	}
	if !s.ReadUint64(&l.Version) || !s.ReadUint64(&l.Generated) || !s.ReadUint64(&flags) || flags != 0 {
		return List{}, canon.Refuse(ErrFormat, "the header is cut short or has flags")
	}
	reserved := readEmpty(&s)
	if comment := readEmpty(&s); !reserved || !comment {
		return List{}, canon.Refuse(ErrFormat, "the header has reserved bytes or a comment")
	}
	for !s.Empty() {
		kind, body, err := readSection(&s)
		if err != nil {
			return List{}, err
		}
		switch kind {
		case sectionCertificates:
			ca, err := readCA(body)
			if err != nil {
				return List{}, err
			}
			l.CAs = append(l.CAs, ca)
		case sectionFingerprintSHA256:
			if l.KeyHashes, err = readHashes(body, l.KeyHashes); err != nil {
				return List{}, err
			}
		default:
			return List{}, canon.Refuse(ErrFormat, "a section of kind %d", kind)
		}
	}
	if err := l.valid(); err != nil {
		return List{}, err
	}
	return l.Canonical(), nil
}

// readHashes reads the body of a SHA-256 fingerprint section, strings of 32 bytes in ascending order, so a hash is
// never read twice.
func readHashes(body cryptobyte.String, read []KeyHash) ([]KeyHash, error) {
	for !body.Empty() {
		raw, ok := readString(&body)
		if !ok || len(raw) != sha256.Size {
			return nil, canon.Refuse(ErrFormat, "a key hash that is cut short or not %d bytes", sha256.Size)
		}
		h := KeyHash(raw)
		if n := len(read); n > 0 && compareHashes(read[n-1], h) >= 0 {
			return nil, canon.Refuse(ErrFormat, "a key hash that is not above the one before it")
		}
		read = append(read, h)
	}
	return read, nil
}

func readCA(body cryptobyte.String) (CA, error) {
	key, err := readKey(&body)
	if err != nil {
		return CA{}, err
	}
	if !readEmpty(&body) {
		return CA{}, canon.Refuse(ErrFormat, "a certificate section with reserved bytes")
	}
	ca := CA{Key: key}
	for !body.Empty() {
		kind, sub, err := readSection(&body)
		if err != nil {
			return CA{}, err
		}
		switch kind {
		case certSerialList:
			for !sub.Empty() {
				var serial uint64
				if !sub.ReadUint64(&serial) {
					return CA{}, canon.Refuse(ErrFormat, "a serial list cut short")
				}
				ca.Serials = append(ca.Serials, Range{serial, serial})
			}
		case certSerialRange:
			var r Range
			if !sub.ReadUint64(&r.Lo) || !sub.ReadUint64(&r.Hi) || !sub.Empty() {
				return CA{}, canon.Refuse(ErrFormat, "a serial range that is not 2 serials")
			}
			ca.Serials = append(ca.Serials, r)
		case certSerialBitmap:
			runs, err := readBitmap(sub)
			if err != nil {
				return CA{}, err
			}
			ca.Serials = append(ca.Serials, runs...)
		case certKeyID:
			for !sub.Empty() {
				id, ok := readString(&sub)
				if !ok {
					return CA{}, canon.Refuse(ErrFormat, "a key ID cut short")
				}
				ca.IDs = append(ca.IDs, string(id))
			}
		default:
			return CA{}, canon.Refuse(ErrFormat, "a certificate subsection of kind %#x", kind)
		}
	}
	return ca, nil
}

func readBitmap(sub cryptobyte.String) ([]Range, error) {
	var offset uint64
	if !sub.ReadUint64(&offset) {
		return nil, canon.Refuse(ErrFormat, "a bitmap cut short")
	}
	mpint, ok := readString(&sub)
	if !ok || !sub.Empty() {
		return nil, canon.Refuse(ErrFormat, "a bitmap cut short or with bytes after it")
	}
	mag, ok := magnitude(mpint)
	if !ok {
		return nil, canon.Refuse(ErrFormat, "a bitmap that is not a positive mpint with no needless 0 byte")
	}
	span := (len(mag)-1)*8 + bits.Len8(mag[0]) // at least 1, since mag is not 0
	switch {
	case span > MaxBitmapSpan:
		return nil, canon.Refuse(ErrFormat, "a bitmap that spans %d serials, past the %d that OpenSSH reads", span, MaxBitmapSpan)
	case offset > math.MaxUint64-uint64(span-1): //nolint:gosec // G115: span-1 is not negative
		return nil, canon.Refuse(ErrFormat, "a bitmap whose serials pass 2^64-1")
	}
	runs := make([]Range, 0, 1)
	for i := range span {
		if mag[len(mag)-1-i/8]>>(i%8)&1 == 0 {
			continue
		}
		serial := offset + uint64(i)
		if n := len(runs); n > 0 && runs[n-1].Hi+1 == serial {
			runs[n-1].Hi = serial
		} else {
			runs = append(runs, Range{serial, serial})
		}
	}
	return runs, nil
}

// magnitude is the big-endian bytes of the positive mpint m, without the leading 0 byte. ok is false for 0, for a
// negative number, and for a 0 byte that the number does not need.
func magnitude(m []byte) ([]byte, bool) {
	switch {
	case len(m) == 0 || m[0]&0x80 != 0:
		return nil, false
	case m[0] != 0:
		return m, true
	case len(m) > 1 && m[1]&0x80 != 0:
		return m[1:], true
	}
	return nil, false
}

func readSection(s *cryptobyte.String) (uint8, cryptobyte.String, error) {
	var kind uint8
	if !s.ReadUint8(&kind) {
		return 0, nil, canon.Refuse(ErrFormat, "a section cut short")
	}
	body, ok := readString(s)
	if !ok || len(body) == 0 {
		return 0, nil, canon.Refuse(ErrFormat, "a section of kind %#x that is cut short or empty", kind)
	}
	return kind, body, nil
}

func readKey(s *cryptobyte.String) (ssh.PublicKey, error) {
	b, ok := readString(s)
	if !ok {
		return nil, canon.Refuse(ErrFormat, "a key cut short")
	}
	k, err := ssh.ParsePublicKey(b)
	if err != nil {
		return nil, canon.Refuse(ErrFormat, "a key that does not parse: %v", err)
	}
	return k, nil
}

func readEmpty(s *cryptobyte.String) bool {
	b, ok := readString(s)
	return ok && len(b) == 0
}

func readString(s *cryptobyte.String) (cryptobyte.String, bool) {
	var n uint32
	var out []byte
	if !s.ReadUint32(&n) || uint64(n) > uint64(len(*s)) || !s.ReadBytes(&out, int(n)) {
		return nil, false
	}
	return out, true
}
