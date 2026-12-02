//go:build unix

package spool

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

var joinSID = bytes.Repeat([]byte{7}, wire.JoinSIDSize)

func joinAnswer(t *testing.T) []byte {
	t.Helper()
	b, err := wire.EncodeJoinAnswer(wire.JoinAnswer{Answer: []byte("an answer"), TB: make([]byte, wire.JoinTagSize), YB: make([]byte, wire.JoinYSize), SID: joinSID})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNoDrainPassTouchesAJoinsInboxFiles(t *testing.T) {
	f := newFixture(t)
	handle, err := wire.EncodeJoinHandle(wire.JoinHandle{Expires: 1, Handle: "ABCD", SID: joinSID})
	if err != nil {
		t.Fatal(err)
	}
	write(t, f.path("inbox", JoinHandleName), handle)
	write(t, f.path("inbox", JoinAnswerName), joinAnswer(t))
	write(t, f.path("inbox", JoinPrefix+"x"), handle)
	s := f.open(t)
	for _, c := range []struct {
		name    string
		pass    func(string) (Result, error)
		refused map[Reason]int
	}{
		{"Drain", s.Drain, map[Reason]int{RefusedEnvelope: 1}},
		{"DrainPolicy", s.DrainPolicy, map[Reason]int{}},
		{"DrainRequests", s.DrainRequests, map[Reason]int{}},
	} {
		r, err := c.pass(build)
		if err != nil || len(r.Items) != 0 || !maps.Equal(r.Refused, c.refused) || !slices.Equal(f.names(t, "inbox"), []string{JoinAnswerName, JoinHandleName}) {
			t.Errorf("%s read %d items and refused %v with %v, leaving %v; want %v refused and the join's 2 files left unread", c.name, len(r.Items),
				r.Refused, err, f.names(t, "inbox"), c.refused)
		}
	}
}

func TestAJoinAnswerIsTakenOnceWhateverItHolds(t *testing.T) {
	for _, c := range []struct {
		name string
		file []byte
		ok   bool
	}{
		{"an answer", joinAnswer(t), true},
		{"a file over the cap", bytes.Repeat([]byte(" "), wire.JoinAnswerCap+1), false},
		{"a file that is no answer", []byte(`{"v":1}`), false},
		{"a directory", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if c.file == nil {
				if err := os.Mkdir(f.path("inbox", JoinAnswerName), 0o700); err != nil {
					t.Fatal(err)
				}
				write(t, f.path("inbox", JoinAnswerName, JoinAnswerName), joinAnswer(t))
			} else {
				write(t, f.path("inbox", JoinAnswerName), c.file)
			}
			s := f.open(t)
			if _, err := s.TakeJoinAnswer(); (err == nil) != c.ok {
				t.Errorf("TakeJoinAnswer = %v, want ok %v", err, c.ok)
			}
			if _, err := s.TakeJoinAnswer(); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a second TakeJoinAnswer = %v, want the file gone", err)
			}
		})
	}
}

// JoinOfferIs believes only a message 1 that root wrote, so that a file of another uid at outbox/join-offer.json is an error
// and never the code that join shows.
func TestJoinOfferIsWhetherRootsOfferIsOfTheCode(t *testing.T) {
	offer := wire.JoinOffer{CoordinatorPin: "ca-sha256:" + strings.Repeat("0", 64), CoordinatorURL: "https://c.example", Offer: []byte("an offer"),
		SID: joinSID, YA: make([]byte, wire.JoinYSize)}
	for _, c := range []struct {
		name  string
		sid   []byte
		owner int
		want  bool
		ok    bool
	}{
		{"message 1 of the code", joinSID, 0, true, true},
		{"message 1 of another code", make([]byte, wire.JoinSIDSize), 0, false, true},
		{"a file of another uid", joinSID, 1, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newFixture(t).open(t)
			if err := s.WriteJoinOffer(offer); err != nil {
				t.Fatal(err)
			}
			s.l.RootUID += c.owner
			if got, err := s.JoinOfferIs(c.sid); got != c.want || (err == nil) != c.ok {
				t.Errorf("JoinOfferIs = %v, %v; want %v and ok %v", got, err, c.want, c.ok)
			}
		})
	}
}
