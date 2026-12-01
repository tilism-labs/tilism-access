package cpace

import (
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/gtank/ristretto255"
)

const (
	dsi       = "CPaceRistretto255"
	hashBlock = sha512.BlockSize
)

// lvCat writes each argument with its length before it, the length as LEB128, which is what encoding/binary's unsigned
// varint is.
func lvCat(xs ...[]byte) []byte {
	var out []byte
	for _, x := range xs {
		out = binary.AppendUvarint(out, uint64(len(x)))
		out = append(out, x...)
	}
	return out
}

// generatorString is the draft's generator_string. The zero padding fills the hash's first block with the DSI and PRS,
// so that the block is hashed the same way for every short PRS.
func generatorString(prs, ci, sid []byte) []byte {
	zpad := max(0, hashBlock-len(lvCat(prs))-len(lvCat([]byte(dsi)))-1)
	return lvCat([]byte(dsi), prs, make([]byte, zpad), ci, sid)
}

// calculateGenerator maps the 64 bytes of SHA-512 of the generator string by RFC 9496's element derivation, so that no
// map to the group is this package's.
func calculateGenerator(prs, ci, sid []byte) (*ristretto255.Element, error) {
	h := sha512.Sum512(generatorString(prs, ci, sid))
	g, err := ristretto255.NewIdentityElement().SetUniformBytes(h[:])
	if err != nil {
		return nil, fmt.Errorf("cpace: deriving the generator: %w", err)
	}
	return g, nil
}

// sampleScalar reads 32 bytes from random with the bits above group_size_bits (252) cleared, as a little-endian
// integer. The integer is then below the group order, so the encoding is canonical.
func sampleScalar(random io.Reader) (*ristretto255.Scalar, error) {
	var b [32]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return nil, fmt.Errorf("cpace: drawing a scalar: %w", err)
	}
	b[31] &= 0x0f
	y, err := ristretto255.NewScalar().SetCanonicalBytes(b[:])
	if err != nil {
		return nil, fmt.Errorf("cpace: drawing a scalar: %w", err)
	}
	return y, nil
}

func scalarMult(y *ristretto255.Scalar, g *ristretto255.Element) []byte {
	return ristretto255.NewIdentityElement().ScalarMult(y, g).Bytes()
}

// scalarMultVfy gives G.I when x does not decode, which includes an x that is not 32 bytes, and otherwise the encoding
// of y times the decoded x.
func scalarMultVfy(y *ristretto255.Scalar, x []byte) []byte {
	p, err := ristretto255.NewIdentityElement().SetCanonicalBytes(x)
	if err != nil {
		return ristretto255.NewIdentityElement().Bytes()
	}
	return scalarMult(y, p)
}

func isIdentity(k []byte) bool {
	return subtle.ConstantTimeCompare(k, ristretto255.NewIdentityElement().Bytes()) == 1
}

// transcriptIR is lv_cat of Ya, ADa, Yb and ADb. The initiator's message comes first, and that order is what tells the
// 2 roles apart.
func transcriptIR(ya, adA, yb, adB []byte) []byte {
	return lvCat(ya, adA, yb, adB)
}

func isk(sid, k, transcript []byte) []byte {
	h := sha512.New()
	h.Write(lvCat([]byte(dsi+"_ISK"), sid, k))
	h.Write(transcript)
	return h.Sum(nil)
}

// macKey takes sid unframed, as the draft gives it.
func macKey(sid, isk []byte) []byte {
	h := sha512.New()
	h.Write([]byte("CPaceMac"))
	h.Write(sid)
	h.Write(isk)
	return h.Sum(nil)
}

func tag(mk, y, ad []byte) []byte {
	m := hmac.New(sha512.New, mk)
	m.Write(lvCat(y, ad))
	return m.Sum(nil)
}
