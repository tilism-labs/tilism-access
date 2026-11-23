package wire

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestParseReadsWhatEncodeWritesForEachKind(t *testing.T) {
	for _, e := range []Envelope{
		{Build: "v1-abc", Kind: KindGrants, Object: []byte("grants"), Sigs: [][]byte{[]byte("s1"), []byte("s2")}},
		{Build: "v1-abc", Kind: KindGrants, Object: []byte("unsigned")},
		{Build: "v1-abc", Kind: KindRevocation, Object: []byte("record"), Sigs: [][]byte{[]byte("s1")}},
		{Build: "v1-abc", Kind: KindSync, Object: []byte(`{"proof":1}`), Sigs: [][]byte{[]byte("armored")}},
	} {
		raw, err := Encode(e)
		if err != nil {
			t.Fatalf("%s: encode: %v", e.Kind, err)
		}
		got, err := Parse(raw)
		if err != nil || got.Build != e.Build || got.Kind != e.Kind || !bytes.Equal(got.Object, e.Object) || !slices.EqualFunc(got.Sigs, e.Sigs, bytes.Equal) {
			t.Errorf("%s: parsed %+v, %v from %s", e.Kind, got, err, raw)
		}
	}
}

func TestEncodeRefusesAnEnvelopeSyncMayNotWrite(t *testing.T) {
	for name, e := range map[string]Envelope{
		"an unknown kind":               {Build: "b", Kind: "bundle", Object: []byte("x")},
		"a sync file with no signature": {Build: "b", Kind: KindSync, Object: []byte("x")},
		"a grants file with no object":  {Build: "b", Kind: KindGrants},
	} {
		if raw, err := Encode(e); !errors.Is(err, ErrEnvelope) {
			t.Errorf("%s: Encode gave %d bytes and %v, want ErrEnvelope", name, len(raw), err)
		}
	}
}

const (
	okBody = `"body":{"object":"AA=="}`
	okTail = `"build":"b","kind":"grants","v":1}`
	okLine = `{` + okBody + `,` + okTail
)

// canon owns its own refusals (a repeated key, trailing bytes, bad UTF-8, whitespace, null), so the table holds only
// what this package decides.
func TestParseRefusesEveryNonEnvelope(t *testing.T) {
	sigs17 := `"` + strings.Repeat(`AA==","`, 16) + `AA=="`
	for _, c := range []struct {
		name string
		raw  string
		is   error
		msg  string
	}{
		{"an unknown field in the body", `{"body":{"hash":"AA==","object":"AA=="},` + okTail, canon.ErrUnknownField, ""},
		{"the design doc's key order", `{"v":1,"build":"b","kind":"grants",` + okBody + `}`, canon.ErrMissingField, ""},
		{"17 signatures", `{"body":{"object":"AA==","sigs":[` + sigs17 + `]},` + okTail, canon.ErrLimit, ""},
		{"a file over every cap", okLine + strings.Repeat(" ", GrantsCap), canon.ErrLimit, ""},
		{"v 2", strings.Replace(okLine, `"v":1`, `"v":2`, 1), nil, "v is not 1"},
		{"an unknown kind", strings.Replace(okLine, `"grants"`, `"bundle"`, 1), nil, "unknown kind"},
		{"no build", strings.Replace(okLine, `"b"`, `""`, 1), nil, "a build ID of 0 bytes"},
		{"a build over MaxBuild", strings.Replace(okLine, `"b"`, `"`+strings.Repeat("b", MaxBuild+1)+`"`, 1), nil, "a build ID of 129 bytes"},
		{"a grants file with a proof", `{"body":{"object":"AA==","proof":"AA=="},` + okTail, nil, "optional sigs"},
		{"a sync file with an object", `{"body":{"object":"AA==","proof":"AA==","sig":"AA=="},"build":"b","kind":"sync","v":1}`, nil, "exactly proof and sig"},
		{"an object written empty", `{"body":{"object":""},` + okTail, canon.ErrNotCanonical, ""},
		{"a body with no object", `{"body":{},` + okTail, nil, "optional sigs"},
		{"an empty signature", `{"body":{"object":"AA==","sigs":[""]},` + okTail, nil, "empty or not base64"},
		{"base64 with a line break", strings.Replace(okLine, `AA==`, `AA\n==`, 1), nil, "line break"},
		{"base64 with stray bits", strings.Replace(okLine, `AA==`, `AB==`, 1), nil, "not base64"},
		{"a revocation file over its cap", `{"body":{"object":"` + strings.Repeat("A", RecordCap) + `"},"build":"b","kind":"revocation","v":1}`, nil, "over the"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.raw))
			if !errors.Is(err, ErrEnvelope) || (c.is != nil && !errors.Is(err, c.is)) || !strings.Contains(err.Error(), c.msg) {
				t.Errorf("Parse gave %v, want ErrEnvelope wrapping %v and saying %q", err, c.is, c.msg)
			}
		})
	}
}

// The largest legal envelope of each kind must fit its cap and fill all but the few bytes that the kinds' frames differ
// by, so a format number that moved fails here.
func TestCapsHoldTheLargestLegalEnvelopeOfEachKind(t *testing.T) {
	if maxGrantsObject != commonv1.MaxGrantsObject || maxRecordObject != commonv1.MaxRecordObject ||
		maxProofObject != commonv1.MaxProofDocBytes || maxProofSig != commonv1.MaxProofSigBytes ||
		maxSig != commonv1.MaxSigBytes || MaxSigs != commonv1.MaxEntrySigs {
		t.Fatal("a format number differs from pkg/proto/common/v1's")
	}
	if got := SyncCap - frame - sigFrame; got != commonv1.MaxProofWire {
		t.Errorf("a sync file's body is %d bytes, not commonv1.MaxProofWire %d", got, commonv1.MaxProofWire)
	}
	sigs := make([][]byte, MaxSigs)
	for i := range sigs {
		sigs[i] = bytes.Repeat([]byte{0xff}, commonv1.MaxSigBytes)
	}
	build := strings.Repeat("b", MaxBuild)
	for _, e := range []Envelope{
		{Build: build, Kind: KindGrants, Object: bytes.Repeat([]byte{0xff}, commonv1.MaxGrantsObject), Sigs: sigs},
		{Build: build, Kind: KindRevocation, Object: bytes.Repeat([]byte{0xff}, commonv1.MaxRecordObject), Sigs: sigs},
		{Build: build, Kind: KindSync, Object: bytes.Repeat([]byte{0xff}, commonv1.MaxProofDocBytes), Sigs: [][]byte{bytes.Repeat([]byte{0xff}, commonv1.MaxProofSigBytes)}},
	} {
		raw, err := Encode(e)
		if err != nil {
			t.Fatalf("%s: the largest legal envelope is refused: %v", e.Kind, err)
		}
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: the largest legal envelope does not parse: %v", e.Kind, err)
		}
		if slack := Cap(e.Kind) - len(raw); slack < 0 || slack > 16 {
			t.Errorf("%s: its cap is %d and the largest legal file %d, a gap of %d", e.Kind, Cap(e.Kind), len(raw), slack)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, e := range []Envelope{
		{Build: "b", Kind: KindGrants, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}},
		{Build: "b", Kind: KindRevocation, Object: []byte("o")},
		{Build: "b", Kind: KindSync, Object: []byte("p"), Sigs: [][]byte{[]byte("s")}},
	} {
		raw, err := Encode(e)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(okLine + "\n"))
	f.Add([]byte(strings.Replace(okLine, `AA==`, `AA\n==`, 1)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := Parse(raw)
		if err != nil {
			if !errors.Is(err, ErrEnvelope) {
				t.Fatalf("a refusal that wraps ErrEnvelope: %v", err)
			}
			return
		}
		if out, err := Encode(e); err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
	})
}
