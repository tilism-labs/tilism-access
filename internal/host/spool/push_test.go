//go:build unix

package spool

import (
	"maps"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func TestResultOfPushCountsEachRefusedLineByItsReason(t *testing.T) {
	lines := "not an envelope\n\n" + string(mustEncode(t, wire.KindSync)) + "\n" + string(mustEncode(t, wire.KindGrants)) + "\n" +
		string(policyFile(t, 1)) + "\n" + string(markerFile(t, 1)) + "\n" + string(requestFile(t)) + "\n"
	p, err := wire.ParsePush([]byte(lines))
	if err != nil {
		t.Fatal(err)
	}
	got := ResultOfPush(p)
	if want := map[Reason]int{RefusedEnvelope: 2, RefusedKind: 4}; !maps.Equal(got.Refused, want) || len(got.Items) != 1 {
		t.Errorf("ResultOfPush gave %d items and %v; want 1 and %v", len(got.Items), got.Refused, want)
	}
}

func mustEncode(t *testing.T, k wire.Kind) []byte {
	t.Helper()
	raw, err := wire.Encode(wire.Envelope{Build: "b", Kind: k, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
