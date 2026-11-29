//go:build unix

package signedjournal

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

const ts = 1_700_000_000

func requestID(n int) string { return fmt.Sprintf("%032x", n) }

func entry(n int) Entry { return Entry{Cert: fmt.Appendf(nil, "cert %d", n), ID: requestID(n), TS: ts} }

func journalFile(entries ...string) string {
	return `{"entries":[` + strings.Join(entries, ",") + `],"v":1}`
}

func journalEntry(id, cert string, at int) string {
	return fmt.Sprintf(`{"cert":%q,"id":%q,"ts":%d}`, cert, id, at)
}

func TestTheJournalRefusesAnIDItHolds(t *testing.T) {
	j, err := Journal{}.Add(entry(1))
	if err != nil {
		t.Fatal(err)
	}
	before := j
	got, err := j.Add(Entry{Cert: []byte("another"), ID: requestID(1), TS: ts + 1})
	if !errors.Is(err, ErrHeld) {
		t.Errorf("Add of a held id: %v; want ErrHeld", err)
	}
	if !reflect.DeepEqual(got, before) || !reflect.DeepEqual(j, before) {
		t.Errorf("the journal after the refused Add is %+v, want %+v", got, before)
	}
}

func TestAFullJournalRefusesANewEntry(t *testing.T) {
	var j Journal
	for i := range MaxEntries {
		e := Entry{Cert: bytes.Repeat([]byte{0xff}, spool.MaxCert), ID: requestID(i + 1), TS: 1<<53 - 1}
		var err error
		if j, err = j.Add(e); err != nil {
			t.Fatalf("Add %d: %v", i+1, err)
		}
	}
	if _, err := j.Add(entry(MaxEntries + 1)); !errors.Is(err, ErrFull) {
		t.Errorf("Add to %d entries: %v; want ErrFull", MaxEntries, err)
	}
	if _, err := Encode(j); err != nil {
		t.Errorf("the largest journal is refused: %v", err)
	}
}

func TestAddKeepsTheEntriesInOrderOfID(t *testing.T) {
	j := Journal{}
	for _, n := range []int{3, 1, 2} {
		var err error
		if j, err = j.Add(entry(n)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, a := range j.Approvals().Entries {
		got = append(got, a.ID)
	}
	if want := []string{requestID(1), requestID(2), requestID(3)}; !reflect.DeepEqual(got, want) || !j.Has(requestID(2)) || j.Has(requestID(4)) {
		t.Errorf("approvals in order %v, want %v; Has must say yes to 2 and no to 4", got, want)
	}
}

func verdict(kept bool) string {
	if kept {
		return "kept"
	}
	return "dropped"
}

// The stored window accepts a request until its ts is 15 minutes behind the clock and up to 30 seconds ahead of it, so an
// entry stays for 16 minutes of the mark past its ts and for the mark before it.
func TestCompactKeepsEveryEntryInsideItsRetentionOfTheMark(t *testing.T) {
	const retention = 16 * 60
	for _, c := range []struct {
		name string
		mark uint64
		kept bool
	}{
		{"ts+16m", ts + retention, true},
		{"ts+16m+1s", ts + retention + 1, false},
		{"30s before ts", ts - 30, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			j, err := Journal{}.Add(entry(1))
			if err != nil {
				t.Fatal(err)
			}
			got, dropped := j.Compact(c.mark)
			if kept := len(got.Entries) == 1; kept != c.kept || dropped == c.kept {
				t.Errorf("mark %s: %s; want %s", c.name, verdict(kept), verdict(c.kept))
			}
			if len(j.Entries) != 1 {
				t.Errorf("Compact changed the journal that it was called on")
			}
		})
	}
}

func TestTheJournalRefusesWhatTheSignerNeverWrites(t *testing.T) {
	over := make([]string, 257)
	for i := range over {
		over[i] = journalEntry(requestID(i+1), "AA==", ts)
	}
	for _, c := range []struct{ name, raw string }{
		{"ids out of order", journalFile(journalEntry(requestID(2), "AA==", ts), journalEntry(requestID(1), "AA==", ts))},
		{"a repeated id", journalFile(journalEntry(requestID(1), "AA==", ts), journalEntry(requestID(1), "AA==", ts))},
		{"an id of 31 digits", journalFile(journalEntry(requestID(1)[1:], "AA==", ts))},
		{"a ts of 0", journalFile(journalEntry(requestID(1), "AA==", 0))},
		{"an empty certificate", journalFile(journalEntry(requestID(1), "", ts))},
		{"a certificate of 4,097 bytes", journalFile(journalEntry(requestID(1), base64.StdEncoding.EncodeToString(make([]byte, spool.MaxCert+1)), ts))},
		{"a certificate in base64 with a line break", journalFile(journalEntry(requestID(1), "AA\n==", ts))},
		{"257 entries", journalFile(over...)},
		{"an unknown field", `{"entries":[],"v":1,"x":1}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if j, err := Decode([]byte(c.raw)); err == nil {
				t.Errorf("decoded a journal with %s as %d entries", c.name, len(j.Entries))
			}
		})
	}
	if b, err := Encode(Journal{Entries: []Entry{{Cert: make([]byte, spool.MaxCert+1), ID: requestID(1), TS: ts}}}); err == nil {
		t.Errorf("encoded a certificate of %d bytes as %s", spool.MaxCert+1, b)
	}
}
