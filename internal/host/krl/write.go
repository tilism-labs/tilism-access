package krl

import (
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
)

// Marshal writes l in the format of PROTOCOL.krl. A list that holds an entry that OpenSSH cannot read is [ErrFormat], and
// nothing is written. Unlike ssh-keygen, Marshal closes a bitmap before a run would stretch it past [MaxBitmapSpan]
// serials.
func Marshal(l List) ([]byte, error) {
	if err := l.valid(); err != nil {
		return nil, err
	}
	l = l.Canonical()
	var b cryptobyte.Builder
	addHeader(&b, l.Version, l.Generated)
	for _, ca := range l.CAs {
		section(&b, sectionCertificates, func(b *cryptobyte.Builder) {
			addString(b, ca.Key.Marshal())
			addString(b, nil)
			writeSerials(b, ca.Serials)
			if len(ca.IDs) > 0 {
				section(b, certKeyID, func(b *cryptobyte.Builder) {
					for _, id := range ca.IDs {
						addString(b, []byte(id))
					}
				})
			}
		})
	}
	if len(l.KeyHashes) > 0 {
		section(&b, sectionFingerprintSHA256, func(b *cryptobyte.Builder) {
			for _, h := range l.KeyHashes {
				addString(b, h[:])
			}
		})
	}
	out, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	return out, nil
}

func addHeader(b *cryptobyte.Builder, version, generated uint64) {
	b.AddBytes([]byte(magic))
	b.AddUint32(formatVersion)
	b.AddUint64(version)
	b.AddUint64(generated)
	b.AddUint64(0)
	addString(b, nil)
	addString(b, nil)
}

func section(b *cryptobyte.Builder, kind uint8, body cryptobyte.BuilderContinuation) {
	b.AddUint8(kind)
	b.AddUint32LengthPrefixed(body)
}

func addString(b *cryptobyte.Builder, s []byte) {
	b.AddUint32LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(s) })
}

// addMPInt adds the positive integer whose big-endian bytes are mag as an RFC 4251 mpint. A 0 byte goes first when the top
// bit is set, so that the number does not read as negative.
func addMPInt(b *cryptobyte.Builder, mag []byte) {
	b.AddUint32LengthPrefixed(func(b *cryptobyte.Builder) {
		if mag[0]&0x80 != 0 {
			b.AddUint8(0)
		}
		b.AddBytes(mag)
	})
}

func writeSerials(b *cryptobyte.Builder, runs []Range) {
	w := &serialWriter{b: b}
	for i, r := range runs {
		final := i == len(runs)-1
		var gap uint64
		if !final {
			gap = runs[i+1].Lo - r.Hi
		}
		w.add(r, gap, final)
	}
	w.close()
}

type serialWriter struct {
	b      *cryptobyte.Builder
	open   uint8
	list   []uint64
	offset uint64
	bits   big.Int
	last   uint64
}

func (w *serialWriter) add(r Range, gap uint64, final bool) {
	kind, fresh := w.choose(r, gap, final)
	if fresh || kind != w.open || kind == certSerialRange {
		w.close()
		w.open, w.offset = kind, r.Lo
	}
	switch kind {
	case certSerialList:
		for s := r.Lo; ; s++ {
			w.list = append(w.list, s)
			if s == r.Hi {
				break
			}
		}
	case certSerialRange:
		section(w.b, certSerialRange, func(b *cryptobyte.Builder) {
			b.AddUint64(r.Lo)
			b.AddUint64(r.Hi)
		})
	case certSerialBitmap:
		for s := r.Lo; ; s++ {
			w.bits.SetBit(&w.bits, int(s-w.offset), 1) //nolint:gosec // G115: choose keeps s-offset under MaxBitmapSpan
			if s == r.Hi {
				break
			}
		}
	}
	w.last = r.Hi
}

// choose is [cheapest]'s choice, unless r would stretch the open bitmap past MaxBitmapSpan, when r starts a new subsection.
// Such a bitmap of r's own spans at most 208 serials, since cheapest picks a range for any longer run.
func (w *serialWriter) choose(r Range, gap uint64, final bool) (kind uint8, fresh bool) {
	contig := r.Hi - r.Lo + 1 // r.Lo is at least 1, so this does not wrap
	var lastGap uint64
	if w.open != 0 {
		lastGap = r.Lo - w.last
	}
	kind, fresh = cheapest(w.open, contig, lastGap, gap, final)
	if kind == certSerialBitmap && !fresh && w.open == certSerialBitmap && r.Hi-w.offset >= MaxBitmapSpan {
		kind, _ = cheapest(0, contig, 0, gap, final)
		fresh = true
	}
	return kind, fresh
}

func (w *serialWriter) close() {
	switch w.open {
	case certSerialList:
		section(w.b, certSerialList, func(b *cryptobyte.Builder) {
			for _, s := range w.list {
				b.AddUint64(s)
			}
		})
	case certSerialBitmap:
		section(w.b, certSerialBitmap, func(b *cryptobyte.Builder) {
			b.AddUint64(w.offset)
			addMPInt(b, w.bits.Bytes())
		})
	}
	w.open, w.list = 0, w.list[:0]
	w.bits.SetInt64(0)
}

// cheapest is ssh-keygen's estimate (choose_next_state) of the subsection kind that adds the fewest bytes for a run of
// contig serials. The costs are counted in bits, as ssh-keygen counts them, and compared in bytes.
func cheapest(open uint8, contig, lastGap, nextGap uint64, final bool) (kind uint8, fresh bool) {
	const start = 8 + 64
	contig, lastGap, nextGap = min(contig, 1<<31), min(lastGap, 1<<31), min(nextGap, 1<<31)
	var list, bitmap, restart uint64
	rng := uint64(8)
	switch open {
	case certSerialList:
		bitmap, restart = start, start
	case certSerialBitmap:
		list, restart = 8, start
	default:
		list, bitmap, restart = 8, start, start
	}
	var next, nextBits uint64
	if !final {
		next, nextBits = start, min(nextGap, start)
	}
	list = bytesOf(list + 64*contig + next)
	rng = bytesOf(rng + 2*64 + next)
	bitmap = bytesOf(bitmap + lastGap + contig + nextBits)
	restart = bytesOf(restart + contig + nextBits)

	kind, cost := uint8(certSerialBitmap), bitmap
	if rng < cost {
		kind, cost = certSerialRange, rng
	}
	if list < cost {
		kind, cost = certSerialList, list
	}
	if restart < cost {
		return certSerialBitmap, true
	}
	return kind, false
}

func bytesOf(bits uint64) uint64 { return (bits + 7) / 8 }
