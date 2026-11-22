package wire

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestSealedCapHoldsTheLargestLegalReport(t *testing.T) {
	for _, largest := range []int{
		max(hostreport.MaxAppliedReport, hostreport.MaxLoginReport, hostreport.MaxClaimReport),
		max(commonv1.MaxAppliedDocBytes, commonv1.MaxLoginsDocBytes, commonv1.MaxClaimsDocBytes),
	} {
		if maxReportPayload != largest {
			t.Fatalf("the payload cap is %d, and the largest report of pkg/hostreport or pkg/proto/common/v1 is %d", maxReportPayload, largest)
		}
	}
	want := Sealed{Payload: bytes.Repeat([]byte{0xff}, maxReportPayload), Sig: bytes.Repeat([]byte{0xfe}, commonv1.MaxSigBytes)}
	raw, err := EncodeSealed(want)
	if err != nil {
		t.Fatalf("the largest legal sealed report is refused: %v", err)
	}
	got, err := ParseSealed(raw)
	if err != nil || !bytes.Equal(got.Payload, want.Payload) || !bytes.Equal(got.Sig, want.Sig) {
		t.Errorf("the largest legal sealed report reads back as %d and %d bytes, %v", len(got.Payload), len(got.Sig), err)
	}
	if len(raw) != SealedCap {
		t.Errorf("the largest legal sealed report is %d bytes, and SealedCap is %d", len(raw), SealedCap)
	}
}

func TestParseSealedRefusesAReportOutsideItsLimits(t *testing.T) {
	for _, c := range []struct{ name, raw string }{
		{"a byte after the object", `{"payload":"cA==","sig":"cw=="}` + "\n"},
		{"an unknown key", `{"payload":"cA==","sig":"cw==","ts":1}`},
		{"an empty payload", `{"payload":"","sig":"cw=="}`},
		{"an empty signature", `{"payload":"cA==","sig":""}`},
		{"a payload over the cap", `{"payload":"` + strings.Repeat("A", (maxReportPayload+3)/3*4) + `","sig":"cw=="}`},
		{"a signature over 4,096 bytes", `{"payload":"cA==","sig":"` + strings.Repeat("A", (commonv1.MaxSigBytes+3)/3*4) + `"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseSealed([]byte(c.raw)); !errors.Is(err, ErrSealed) {
				t.Errorf("ParseSealed gave %v, want ErrSealed", err)
			}
		})
	}
}
