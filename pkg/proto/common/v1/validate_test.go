package commonv1_test

import (
	"strings"
	"testing"

	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestValidateRecordPageStopsAtTheBatchLimit(t *testing.T) {
	record := func(object int) *commonv1.Entry { return &commonv1.Entry{Object: make([]byte, object)} }
	full := []*commonv1.Entry{record(commonv1.MaxRecordObject), record(commonv1.MaxRecordObject), record(commonv1.MaxRecordObject),
		record(commonv1.MaxRecordObject), record(commonv1.MaxRecordObject)}
	room := commonv1.MaxRecordBatch
	for _, e := range full {
		room -= commonv1.EncodedLen(e)
	}
	tail := (room - 64) / 4 * 3
	for _, tc := range []struct {
		name    string
		entries []*commonv1.Entry
		want    string // empty means the page is valid
	}{
		{"page at the limit", append(full[:5:5], record(tail)), ""},
		{"page 4 bytes over the limit", append(full[:5:5], record(tail+1)), "over the 524288 limit"},
		{"empty page", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := commonv1.ValidateRecordPage(tc.entries)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("got %v, want valid", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateSignedRefusesAPayloadOverItsCap(t *testing.T) {
	s := &commonv1.Signed{Payload: make([]byte, 5), Sig: []byte("s")}
	if err := commonv1.ValidateSigned(s, 4); err == nil || !strings.Contains(err.Error(), "over the 4 limit") {
		t.Errorf("got %v, want an error that the payload is over the 4 limit", err)
	}
}
