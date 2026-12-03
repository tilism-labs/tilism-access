// Package krl writes and reads the key revocation list (KRL) that sshd's RevokedKeys names, in the format of OpenSSH's
// PROTOCOL.krl. [Marshal] never writes a bitmap that spans more than [MaxBitmapSpan] serials, since OpenSSH refuses a larger
// one and sshd treats a list that it cannot load as every key revoked.
package krl

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// MaxBitmapSpan is the most serials that 1 bitmap subsection spans, from its offset to its highest bit. OpenSSH refuses a
// bitmap bignum of more than 16,384 bits.
const MaxBitmapSpan = 16_384

// ErrFormat is bytes that [Parse] does not read as a list that [Marshal] writes, or a [List] that Marshal cannot write.
var ErrFormat = errors.New("krl: not a key revocation list of the kinds that Tilism Access writes")

const (
	magic         = "SSHKRL\n\x00"
	formatVersion = 1

	sectionCertificates      = 1
	sectionFingerprintSHA256 = 5

	certSerialList   = 0x20
	certSerialRange  = 0x21
	certSerialBitmap = 0x22
	certKeyID        = 0x23
)

type List struct {
	// Version is the header's krl_version, which sshd does not judge.
	Version uint64
	// Generated is the header's generated_date, in seconds since 1970-01-01 UTC.
	Generated uint64
	// KeyHashes are the hashes of the revoked keys ([HashOf]). sshd refuses a key whose hash is one of them, and every
	// certificate of that key.
	KeyHashes []KeyHash
	CAs       []CA
}

// KeyHash is the SHA-256 of a plain key's wire encoding, which is how a list's SHA-256 fingerprint section names a key.
// Its String is "SHA256:" and the unpadded base64.
type KeyHash [sha256.Size]byte

// HashOf is the hash that sshd looks up for k. A certificate hashes as the key that it certifies, so a list that revokes
// a key revokes every certificate of it.
func HashOf(k ssh.PublicKey) KeyHash {
	if c, isCert := k.(*ssh.Certificate); isCert {
		k = c.Key
	}
	return sha256.Sum256(k.Marshal())
}

func (h KeyHash) String() string { return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:]) }

func compareHashes(a, b KeyHash) int { return bytes.Compare(a[:], b[:]) }

type CA struct {
	Key     ssh.PublicKey
	Serials []Range
	// IDs are certificate key IDs. sshd revokes a certificate whose key ID is one of them, whatever its serial.
	IDs []string
}

// Range is the serials from Lo to Hi, both included. sshd never revokes serial 0, so neither is 0.
type Range struct{ Lo, Hi uint64 }

// Canonical is l in the 1 form that [Marshal] writes and [Parse] returns, so 2 lists that revoke the same have the same
// Canonical form. A CA that revokes nothing is left out.
func (l List) Canonical() List {
	out := List{Version: l.Version, Generated: l.Generated, KeyHashes: slices.Clone(l.KeyHashes)}
	slices.SortFunc(out.KeyHashes, compareHashes)
	out.KeyHashes = slices.Compact(out.KeyHashes)

	byCA := map[string]int{}
	for _, ca := range l.CAs {
		i, seen := byCA[blob(ca.Key)]
		if !seen {
			i = len(out.CAs)
			byCA[blob(ca.Key)] = i
			out.CAs = append(out.CAs, CA{Key: ca.Key})
		}
		out.CAs[i].Serials = append(out.CAs[i].Serials, ca.Serials...)
		out.CAs[i].IDs = append(out.CAs[i].IDs, ca.IDs...)
	}
	out.CAs = slices.DeleteFunc(out.CAs, func(ca CA) bool { return len(ca.Serials) == 0 && len(ca.IDs) == 0 })
	for i := range out.CAs {
		out.CAs[i].Serials = mergeRanges(out.CAs[i].Serials)
		slices.Sort(out.CAs[i].IDs)
		out.CAs[i].IDs = slices.Compact(out.CAs[i].IDs)
	}
	slices.SortFunc(out.CAs, func(a, b CA) int { return compareKeys(a.Key, b.Key) })
	return out
}

// mergeRanges is rs as the fewest ranges that hold the same serials, in ascending order, with ranges that overlap or
// abut joined.
func mergeRanges(rs []Range) []Range {
	rs = slices.Clone(rs)
	slices.SortFunc(rs, func(a, b Range) int { return cmp.Compare(a.Lo, b.Lo) })
	out := make([]Range, 0, len(rs))
	for _, r := range rs {
		if n := len(out); n > 0 && (out[n-1].Hi == ^uint64(0) || r.Lo <= out[n-1].Hi+1) {
			out[n-1].Hi = max(out[n-1].Hi, r.Hi)
			continue
		}
		out = append(out, r)
	}
	return out
}

func (l List) Equal(o List) bool {
	a, b := l.Canonical(), o.Canonical()
	return a.Version == b.Version && a.Generated == b.Generated &&
		slices.Equal(a.KeyHashes, b.KeyHashes) &&
		slices.EqualFunc(a.CAs, b.CAs, func(x, y CA) bool {
			return sameKey(x.Key, y.Key) && slices.Equal(x.Serials, y.Serials) && slices.Equal(x.IDs, y.IDs)
		})
}

// Holds is whether l revokes every key, serial and ID that o revokes. The headers are not compared.
func (l List) Holds(o List) bool {
	have, want := l.Canonical(), o.Canonical()
	for _, h := range want.KeyHashes {
		if _, found := slices.BinarySearchFunc(have.KeyHashes, h, compareHashes); !found {
			return false
		}
	}
	for _, ca := range want.CAs {
		i, found := slices.BinarySearchFunc(have.CAs, ca.Key, func(c CA, k ssh.PublicKey) int { return compareKeys(c.Key, k) })
		if !found || !holdsSerials(have.CAs[i].Serials, ca.Serials) || !holdsIDs(have.CAs[i].IDs, ca.IDs) {
			return false
		}
	}
	return true
}

func holdsSerials(have, want []Range) bool {
	for _, r := range want {
		i, _ := slices.BinarySearchFunc(have, r.Lo, func(h Range, lo uint64) int { return cmp.Compare(h.Lo, lo) })
		if i < len(have) && have[i].Lo == r.Lo {
			i++
		}
		if i == 0 || have[i-1].Hi < r.Hi {
			return false
		}
	}
	return true
}

func holdsIDs(have, want []string) bool {
	for _, id := range want {
		if _, found := slices.BinarySearch(have, id); !found {
			return false
		}
	}
	return true
}

// valid holds each entry of l to what OpenSSH reads: a CA that names.KeyType takes and that is not a certificate, ranges
// above serial 0 that run upwards, and no ID with a NUL.
func (l List) valid() error {
	for _, ca := range l.CAs {
		if err := caKey(ca.Key); err != nil {
			return fmt.Errorf("%w: CA: %w", ErrFormat, err)
		}
		for _, r := range ca.Serials {
			if r.Lo == 0 || r.Lo > r.Hi {
				return fmt.Errorf("%w: the serials %d to %d, which are not a range of serials above 0", ErrFormat, r.Lo, r.Hi)
			}
		}
		for _, id := range ca.IDs {
			if strings.Contains(id, "\x00") {
				return fmt.Errorf("%w: a certificate ID that holds a NUL", ErrFormat)
			}
		}
	}
	return nil
}

func caKey(k ssh.PublicKey) error {
	if _, isCert := k.(*ssh.Certificate); isCert {
		return errors.New("a certificate, not a plain key")
	}
	return names.KeyType(k)
}

func blob(k ssh.PublicKey) string { return string(k.Marshal()) }

func compareKeys(a, b ssh.PublicKey) int { return bytes.Compare(a.Marshal(), b.Marshal()) }

func sameKey(a, b ssh.PublicKey) bool { return compareKeys(a, b) == 0 }
