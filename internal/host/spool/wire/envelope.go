package wire

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// Kind is an envelope's kind. Routing comes only from this field of a decoded envelope, never from a file name.
type Kind string

// The 3 kinds of a spool file. A sync proof's payload and signature are carried as the 1 object and 1 signature of a
// signed object, so every kind has the same shape after Parse.
const (
	KindGrants     Kind = "grants"
	KindRevocation Kind = "revocation"
	KindSync       Kind = "sync"
)

// The formats' own numbers, which the caps below are built from. pkg/proto/common/v1 holds the same ones but cannot be
// imported here (it brings protobuf into apply), so a test holds each to it.
const (
	maxGrantsObject = 4 << 20
	maxRecordObject = 64 << 10
	maxProofObject  = 1024
	maxProofSig     = 310
	maxSig          = 4096
)

// MaxSigs is the most signatures an envelope may carry. MaxBuild is the longest build ID, which is sync's
// `main.version` and git commit.
const (
	MaxSigs  = 16
	MaxBuild = 128
)

// frame is what the envelope adds around its body: the longest kind's frame with every value empty, and a build ID of
// the longest length. sigFrame is a signature's quotes and a comma.
const (
	frame    = len(`{"body":{"object":"","sigs":[]},"build":"","kind":"revocation","v":1}`) + MaxBuild
	sigFrame = len(`,""`)
)

// A file cap is the object cap in base64, plus room for MaxSigs signatures of the longest length, plus the frame, so
// that every object that Parse accepts fits in its file.
const (
	GrantsCap = (maxGrantsObject+2)/3*4 + MaxSigs*((maxSig+2)/3*4+sigFrame) + frame
	RecordCap = (maxRecordObject+2)/3*4 + MaxSigs*((maxSig+2)/3*4+sigFrame) + frame
	SyncCap   = (maxProofObject+2)/3*4 + (maxProofSig+2)/3*4 + sigFrame + frame
)

// Cap is the most bytes a file of kind k may have, and 0 for a kind that does not exist.
func Cap(k Kind) int {
	switch k {
	case KindGrants:
		return GrantsCap
	case KindRevocation:
		return RecordCap
	case KindSync:
		return SyncCap
	}
	return 0
}

// Envelope is a decoded v1 spool file: Object is the signed bytes, exactly as they were signed, and Sigs are the
// armored signatures over them.
type Envelope struct {
	Build  string
	Kind   Kind
	Object []byte
	Sigs   [][]byte
}

// ErrEnvelope wraps every reason a file is not a v1 envelope. When canon refused the bytes, its sentinel is wrapped too.
var ErrEnvelope = errors.New("not a v1 spool envelope")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrEnvelope, fmt.Sprintf(format, a...))
}

// The kinds share 1 body type, because canon has no union, and Parse holds each kind to the fields it needs.
type wireEnvelope struct {
	Body  wireBody `bundle:"body"`
	Build string   `bundle:"build"`
	Kind  string   `bundle:"kind"`
	V     uint64   `bundle:"v"`
}

type wireBody struct {
	Object string   `bundle:"object,omitempty"`
	Proof  string   `bundle:"proof,omitempty"`
	Sig    string   `bundle:"sig,omitempty"`
	Sigs   []string `bundle:"sigs,omitempty"`
}

// envelopeLimits are canon's caps for an envelope of any kind. The depth is the schema's own (the envelope, its body
// and the signature list), so a document nested deeper is refused whatever it says.
var envelopeLimits = canon.Limits{MaxBytes: GrantsCap, MaxDepth: 3, MaxKey: 6, MaxString: GrantsCap, MaxEntries: MaxSigs,
	MaxValues: 8 + MaxSigs, MaxHeld: GrantsCap + 128<<10}

// Parse decodes a spool file, accepting only canon's canonical form (what Encode writes), the fields of its kind and no
// others, and the file cap of its kind. It does not look at the object.
func Parse(raw []byte) (Envelope, error) {
	var w wireEnvelope
	if _, err := canon.Decode(raw, envelopeLimits, &w); err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	k := Kind(w.Kind)
	switch {
	case w.V != 1:
		return Envelope{}, bad("v is not 1")
	case Cap(k) == 0:
		return Envelope{}, bad("unknown kind")
	case len(raw) > Cap(k):
		return Envelope{}, bad("%d bytes, over the %d a %s file may have", len(raw), Cap(k), k)
	case w.Build == "" || len(w.Build) > MaxBuild:
		return Envelope{}, bad("a build ID of %d bytes, not 1 to %d", len(w.Build), MaxBuild)
	}
	object, sigs := w.Body.Object, w.Body.Sigs
	if k == KindSync {
		if w.Body.Proof == "" || w.Body.Sig == "" || object != "" || len(sigs) != 0 {
			return Envelope{}, bad("a sync body is exactly proof and sig")
		}
		object, sigs = w.Body.Proof, []string{w.Body.Sig}
	} else if object == "" || w.Body.Proof != "" || w.Body.Sig != "" {
		return Envelope{}, bad("a %s body is an object and optional sigs", k)
	}
	e := Envelope{Build: w.Build, Kind: k}
	var err error
	if e.Object, err = unbase64(object); err != nil {
		return Envelope{}, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	for _, s := range sigs {
		b, err := unbase64(s)
		if err != nil || len(b) == 0 {
			return Envelope{}, bad("a signature is empty or not base64")
		}
		e.Sigs = append(e.Sigs, b)
	}
	return e, nil
}

// unbase64 is standard base64 with padding and no line breaks, so that 1 byte string has 1 spelling. The envelope and
// the sealed report share it, and each caller wraps its error in its own sentinel.
func unbase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64 holds a line break")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("not base64")
	}
	return b, nil
}

// Encode writes e as the canonical envelope that Parse accepts, for tlmaccess-syncd. It refuses anything that Parse
// would refuse, because it reads back what it wrote.
func Encode(e Envelope) ([]byte, error) {
	w := wireEnvelope{Build: e.Build, Kind: string(e.Kind), V: 1}
	enc := base64.StdEncoding.EncodeToString
	switch {
	case e.Kind == KindSync && len(e.Sigs) == 1:
		w.Body = wireBody{Proof: enc(e.Object), Sig: enc(e.Sigs[0])}
	case e.Kind == KindGrants || e.Kind == KindRevocation:
		w.Body.Object = enc(e.Object)
		for _, s := range e.Sigs {
			w.Body.Sigs = append(w.Body.Sigs, enc(s))
		}
	default:
		return nil, bad("%d signatures cannot make a %q file", len(e.Sigs), e.Kind)
	}
	raw, err := canon.Encode(&w)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnvelope, err)
	}
	if _, err := Parse(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
