package wire

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func pushLine(t *testing.T, k Kind, build string) string {
	t.Helper()
	raw, err := Encode(Envelope{Build: build, Kind: k, Object: []byte("object"), Sigs: [][]byte{[]byte("sig")}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func TestParsePushRefusesWholeAPushThatBreaksItsFraming(t *testing.T) {
	good := pushLine(t, KindGrants, "b")
	for _, c := range []struct{ name, raw string }{
		{"a push over the byte cap", strings.Repeat("a", MaxPush) + "\n"},
		{"an empty push", ""},
		{"a push whose last line has no line end", good + strings.TrimSuffix(good, "\n")},
		{"a push of more lines than a run reads", strings.Repeat(good, MaxFiles+1)},
	} {
		if p, err := ParsePush([]byte(c.raw)); !errors.Is(err, ErrPush) || len(p.Items) != 0 {
			t.Errorf("%s: ParsePush read %d items and gave %v; want none and ErrPush", c.name, len(p.Items), err)
		}
	}
}

func TestParsePushJudgesEachLineOnItsOwn(t *testing.T) {
	raw := pushLine(t, KindGrants, "a build that is not apply's") + "not an envelope\n" + pushLine(t, KindSync, "b") + "\n" +
		pushLine(t, KindRevocation, "b")
	p, err := ParsePush([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []Kind
	for _, e := range p.Items {
		kinds = append(kinds, e.Kind)
	}
	var unread []int
	var syncProofs []int
	for _, l := range p.Lines {
		unread = append(unread, l.Line)
		if errors.Is(l.Why, ErrSyncProof) {
			syncProofs = append(syncProofs, l.Line)
		}
	}
	if !slices.Equal(kinds, []Kind{KindGrants, KindRevocation}) || !slices.Equal(unread, []int{2, 3, 4}) || !slices.Equal(syncProofs, []int{3}) {
		t.Errorf("read kinds %v, unread lines %v, sync proofs %v; want grants and revocation, lines 2 to 4, and line 3 as the proof", kinds, unread, syncProofs)
	}
}
