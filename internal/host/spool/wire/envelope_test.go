package wire

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestParseReadsWhatEncodeWritesForEachKind(t *testing.T) {
	for _, e := range []Envelope{
		{Build: "v1-abc", Kind: KindGrants, Object: []byte("grants"), Sigs: [][]byte{[]byte("s1"), []byte("s2")}},
		{Build: "v1-abc", Kind: KindGrants, Object: []byte("unsigned")},
		{Build: "v1-abc", Kind: KindRevocation, Object: []byte("record"), Sigs: [][]byte{[]byte("s1")}},
		{Build: "v1-abc", Kind: KindSync, Object: []byte(`{"proof":1}`), Sigs: [][]byte{[]byte("armored")}},
		{Build: "v1-abc", Kind: KindPolicy, Object: []byte("policy"), Sigs: [][]byte{[]byte("s1")}, Version: 7},
		{Build: "v1-abc", Kind: KindPolicy, Object: []byte("unsigned policy"), Version: canon.MaxSafeInt},
		{Build: "v1-abc", Kind: KindRequest, Object: []byte("request"), Sigs: [][]byte{[]byte("s1")}},
		{Build: "v1-abc", Kind: KindMarker, Head: 5},
		{Build: "v1-abc", Kind: KindMarker, Gone: true},
		{Build: "v1-abc", Kind: KindMarker, Head: 5, Version: 4},
		{Build: "v1-abc", Kind: KindMarker, Gone: true, Version: 4, Hash: "sha256:" + strings.Repeat("a", 64)},
	} {
		raw, err := Encode(e)
		if err != nil {
			t.Fatalf("%s: encode: %v", e.Kind, err)
		}
		got, err := Parse(raw)
		if err != nil || got.Build != e.Build || got.Kind != e.Kind || !bytes.Equal(got.Object, e.Object) || !slices.EqualFunc(got.Sigs, e.Sigs, bytes.Equal) ||
			got.Version != e.Version || got.Hash != e.Hash || got.Head != e.Head || got.Gone != e.Gone {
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
	okBody      = `"body":{"object":"AA=="}`
	okTail      = `"build":"b","kind":"grants","v":1}`
	okLine      = `{` + okBody + `,` + okTail
	policyTail  = `"build":"b","kind":"policy","v":1}`
	markerTail  = `"build":"b","kind":"marker","v":1}`
	requestTail = `"build":"b","kind":"request","v":1}`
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
		{"an unknown field in the body", `{"body":{"object":"AA==","vers":1},` + okTail, canon.ErrUnknownField, ""},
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
		{"a grants file over its own cap and under the policy cap", `{"body":{"object":"` + strings.Repeat("A", GrantsCap+1-len(`{"body":{"object":""},`+okTail)) + `"},` + okTail, nil, "over the"},
		{"a marker over its cap", `{"body":{"object":"` + strings.Repeat("A", MarkerCap) + `"},` + markerTail, nil, "over the 512"},
		{"a grants file with a version", `{"body":{"object":"AA==","version":1},` + okTail, nil, "a grants body is an object"},
		{"a sync file with a version", `{"body":{"proof":"AA==","sig":"AA==","version":1},"build":"b","kind":"sync","v":1}`, nil, "exactly proof and sig"},
		{"a policy file with no version", `{` + okBody + `,` + policyTail, nil, "a policy body is"},
		{"a policy file with version 0 written", `{"body":{"object":"AA==","version":0},` + policyTail, canon.ErrNotCanonical, ""},
		{"a policy file with version 2^53", `{"body":{"object":"AA==","version":9007199254740992},` + policyTail, canon.ErrNotCanonical, ""},
		{"a policy file with a head", `{"body":{"head":1,"object":"AA==","version":1},` + policyTail, nil, "a policy body is"},
		{"a policy file with a proof", `{"body":{"object":"AA==","proof":"AA==","version":1},` + policyTail, nil, "a policy body is"},
		{"a marker with a head and gone", `{"body":{"gone":true,"head":1},` + markerTail, nil, "exactly 1 of head and gone"},
		{"a marker with neither", `{"body":{},` + markerTail, nil, "exactly 1 of head and gone"},
		{"a marker with an object", `{"body":{"head":1,"object":"AA=="},` + markerTail, nil, "exactly 1 of head and gone"},
		{"a marker with a hash and no version", `{"body":{"hash":"sha256:x","head":1},` + markerTail, nil, "names the record of its version"},
		{"a policy file with a hash", `{"body":{"hash":"sha256:x","object":"AA==","version":1},` + policyTail, nil, "only a marker has a hash"},
		{"a request with no signature", `{` + okBody + `,` + requestTail, nil, "exactly 1 sig"},
		{"a request with 2 signatures", `{"body":{"object":"AA==","sigs":["AA==","AA=="]},` + requestTail, nil, "exactly 1 sig"},
		{"a request with a version", `{"body":{"object":"AA==","sigs":["AA=="],"version":1},` + requestTail, nil, "exactly 1 sig"},
		{"a marker with a head over 2^53-1", `{"body":{"head":9007199254740992},` + markerTail, canon.ErrNotCanonical, ""},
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
		maxSig != commonv1.MaxSigBytes || MaxSigs != commonv1.MaxEntrySigs || maxRequestObject != agentdoc.MaxRequest {
		t.Fatal("a format number differs from its owner's: pkg/proto/common/v1, or pkg/agentdoc for maxRequestObject")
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
		{Build: build, Kind: KindPolicy, Object: bytes.Repeat([]byte{0xff}, commonv1.MaxGrantsObject), Sigs: sigs, Version: canon.MaxSafeInt},
		{Build: build, Kind: KindRequest, Object: bytes.Repeat([]byte{0xff}, agentdoc.MaxRequest), Sigs: sigs[:1]},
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
	if got, want := PolicyCap-GrantsCap, len(`,"version":9007199254740991`); got != want {
		t.Errorf("a policy file has %d bytes more than a grants file, want the %d of a version", got, want)
	}
	if PolicyRunBytes != 11_360_720 {
		t.Errorf("the policy pass reads %d bytes, want 11360720", PolicyRunBytes)
	}
	if RequestCap != 8_396 || RequestRunBytes != 268_672 {
		t.Errorf("the request pass reads files of %d bytes in %d, want 8396 and 268672", RequestCap, RequestRunBytes)
	}
	marker, err := Encode(Envelope{Build: build, Kind: KindMarker, Head: canon.MaxSafeInt, Version: canon.MaxSafeInt, Hash: "sha256:" + strings.Repeat("f", 64)})
	if err != nil || len(marker) > MarkerCap {
		t.Errorf("the largest marker is %d bytes with %v, over the cap of %d", len(marker), err, MarkerCap)
	}
}

func FuzzParse(f *testing.F) {
	for _, e := range []Envelope{
		{Build: "b", Kind: KindGrants, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}},
		{Build: "b", Kind: KindRevocation, Object: []byte("o")},
		{Build: "b", Kind: KindSync, Object: []byte("p"), Sigs: [][]byte{[]byte("s")}},
		{Build: "b", Kind: KindPolicy, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}, Version: 3},
		{Build: "b", Kind: KindRequest, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}},
		{Build: "b", Kind: KindMarker, Head: 3},
		{Build: "b", Kind: KindMarker, Gone: true},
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
