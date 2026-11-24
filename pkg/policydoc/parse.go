package policydoc

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// MaxDocument is the largest policy document, in bytes. Schemas that carry one derive their caps from it.
const MaxDocument = 4 << 20

// limits hold for signed input too, since the coordinator holds a signing key and the threat model treats it as hostile.
// The object is at most 4 MiB, as a grants document is.
var limits = canon.Limits{MaxBytes: MaxDocument, MaxDepth: 8, MaxKey: 64, MaxString: 8 << 10, MaxEntries: 4096, MaxValues: 512_000, MaxHeld: 32 << 20}

func decode(raw []byte) (*Doc, int, error) {
	d := new(Doc)
	charged, err := canon.Decode(raw, limits, d)
	if err == nil {
		err = validate(d)
	}
	if err != nil {
		return nil, charged, err
	}
	return d, charged, nil
}

// Encode returns the canonical bytes of d, after reading them back as [ParseDraft] does, so the CLI cannot sign a document
// that [Parse] would refuse.
func Encode(d *Doc) ([]byte, error) {
	raw, err := canon.Encode(d)
	if err != nil {
		return nil, err
	}
	if _, _, err := decode(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Hash is the value that the next document's Previous takes: "sha256:" and the lower-case hex of the SHA-256 of the
// canonical bytes of the document it follows.
func Hash(raw []byte) string {
	h := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(h[:])
}

// ParseHash is the inverse of [Hash]: the 32 bytes of the SHA-256 that s spells. Any other text is refused with
// [ErrInvalid], and the refusal clips s.
func ParseHash(s string) ([sha256.Size]byte, error) {
	// The length is checked before Decode, which writes as many bytes as the digits spell.
	if names.ValidPreviousHash(s) {
		var h [sha256.Size]byte
		if _, err := hex.Decode(h[:], []byte(strings.TrimPrefix(s, "sha256:"))); err == nil {
			return h, nil
		}
	}
	return [sha256.Size]byte{}, refuse(ErrInvalid, "%s is not sha256: and 64 lower-case hex digits", quote(s))
}

// Parsed is a policy document that a verifier accepted, decoded, with the keys that signed it. Only [Parse] makes a
// non-zero Parsed, and [Check] takes it and not a [Draft], so a document that nobody signed cannot reach the rules of
// the chain.
type Parsed struct {
	signer sshsig.Verified
	doc    *Doc
}

// Parse decodes the message that v carries, which has to have been verified in [Namespace], so a message that was signed
// for another purpose is [ErrNamespace]. It panics on the zero Verified.
func Parse(v sshsig.Verified) (Parsed, error) {
	if ns := v.Namespace(); ns != Namespace {
		return Parsed{}, refuse(ErrNamespace, "%s", quote(ns))
	}
	d, _, err := decode(v.Message())
	if err != nil {
		return Parsed{}, err
	}
	return Parsed{signer: v, doc: d}, nil
}

// valid panics on the zero Parsed, as [sshsig.Verified] does: the zero value means the caller skipped the parser, which
// is a bug in the caller and not an input to refuse.
func (p Parsed) valid() {
	if p.doc == nil {
		panic("policydoc: use of a zero Parsed, which Parse did not make")
	}
}

// Doc is a copy of the document. It is read-only and panics on the zero Parsed.
func (p Parsed) Doc() Doc {
	p.valid()
	return *p.doc
}

// Keys are the distinct keys that signed the document. It panics on the zero Parsed.
func (p Parsed) Keys() []ssh.PublicKey {
	p.valid()
	return p.signer.Keys()
}

// Bytes is a copy of the canonical bytes that were verified. It panics on the zero Parsed.
func (p Parsed) Bytes() []byte {
	p.valid()
	return p.signer.Message()
}

// Hash is the [Hash] of the bytes that were verified, which the next document names as its Previous. It panics on the
// zero Parsed.
func (p Parsed) Hash() string {
	p.valid()
	return Hash(p.signer.Message())
}

// Draft is a policy document that nobody has signed, read for the CLI to show, edit or sign. It is a different type
// from [Parsed], and [Check] does not take it.
type Draft struct {
	doc *Doc
}

// ParseDraft decodes raw as an unsigned document, with the same decoder, caps and refusals as [Parse].
func ParseDraft(raw []byte) (Draft, error) {
	d, _, err := decode(raw)
	if err != nil {
		return Draft{}, err
	}
	return Draft{doc: d}, nil
}

// DraftDoc is a copy of the document. It is read-only and panics on the zero Draft. Its name differs from [Parsed.Doc],
// so that no interface that asks for Parsed's methods is satisfied by a draft.
func (d Draft) DraftDoc() Doc {
	if d.doc == nil {
		panic("policydoc: use of a zero Draft, which ParseDraft did not make")
	}
	return *d.doc
}
