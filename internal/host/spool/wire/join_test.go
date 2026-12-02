package wire

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

func TestJoinFileCapsHoldTheOfferAndTheAnswerOfHostanchor(t *testing.T) {
	if maxJoinOffer != hostanchor.MaxOffer || maxJoinAnswer != hostanchor.MaxAnswer {
		t.Errorf("the join files hold an offer of %d and an answer of %d bytes, and hostanchor's caps are %d and %d",
			maxJoinOffer, maxJoinAnswer, hostanchor.MaxOffer, hostanchor.MaxAnswer)
	}
}

func TestTheJoinHandleAlphabetIsAgentdocsCodeAlphabet(t *testing.T) {
	for b := range 256 {
		s := string(rune(b))
		if strings.Contains(joinCodeAlphabet, s) != agentdoc.InCodeAlphabet(s) {
			t.Errorf("the spool and agentdoc disagree on %q", s)
		}
	}
}

func TestJoinFilesRefuseWhatTheirKindDoesNotHold(t *testing.T) {
	file := func(w any) []byte {
		b, err := canon.Encode(w)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b64 := func(n int) string { return enc(bytes.Repeat([]byte{1}, n)) }
	offer := func(edit func(*wireJoinOffer)) []byte {
		w := wireJoinOffer{CoordinatorPin: "sha256:" + strings.Repeat("0", 64), CoordinatorURL: "https://c.example", Kind: string(KindJoinOffer),
			Offer: b64(9), SID: b64(JoinSIDSize), V: 1, YA: b64(JoinYSize)}
		if edit != nil {
			edit(&w)
		}
		return file(&w)
	}
	handle := func(edit func(*wireJoinHandle)) []byte {
		w := wireJoinHandle{Expires: 1, Handle: "ABCD", Kind: string(KindJoinHandle), SID: b64(JoinSIDSize), V: 1}
		if edit != nil {
			edit(&w)
		}
		return file(&w)
	}
	answer := func(edit func(*wireJoinAnswer)) []byte {
		w := wireJoinAnswer{Answer: b64(9), Kind: string(KindJoinAnswer), SID: b64(JoinSIDSize), TB: b64(JoinTagSize), V: 1, YB: b64(JoinYSize)}
		if edit != nil {
			edit(&w)
		}
		return file(&w)
	}
	outcome := func(edit func(*wireJoinOutcome)) []byte {
		w := wireJoinOutcome{Kind: string(KindJoinOutcome), SID: b64(JoinSIDSize), TA: b64(JoinTagSize), V: 1}
		if edit != nil {
			edit(&w)
		}
		return file(&w)
	}
	readOffer := func(b []byte) error { _, err := ParseJoinOffer(b); return err }
	readHandle := func(b []byte) error { _, err := ParseJoinHandle(b); return err }
	readAnswer := func(b []byte) error { _, err := ParseJoinAnswer(b); return err }
	readOutcome := func(b []byte) error { _, err := ParseJoinOutcome(b); return err }
	if err := errors.Join(readOffer(offer(nil)), readHandle(handle(nil)), readAnswer(answer(nil)), readOutcome(outcome(nil))); err != nil {
		t.Fatalf("a file that the table edits is refused before its edit: %v", err)
	}
	for _, c := range []struct {
		name string
		read func([]byte) error
		file []byte
	}{
		{"a file over its cap", readHandle, bytes.Repeat([]byte(" "), JoinHandleCap+1)},
		{"a v other than 1", readHandle, handle(func(w *wireJoinHandle) { w.V = 2 })},
		{"a file of another kind", readOutcome, outcome(func(w *wireJoinOutcome) { w.Kind = string(KindJoinHandle) })},
		{"an offer with no coordinator URL", readOffer, offer(func(w *wireJoinOffer) { w.CoordinatorURL = "" })},
		{"an offer with no coordinator pin", readOffer, offer(func(w *wireJoinOffer) { w.CoordinatorPin = "" })},
		{"a sid of 15 bytes", readOffer, offer(func(w *wireJoinOffer) { w.SID = b64(JoinSIDSize - 1) })},
		{"a Ya of 31 bytes", readOffer, offer(func(w *wireJoinOffer) { w.YA = b64(JoinYSize - 1) })},
		{"an empty offer", readOffer, offer(func(w *wireJoinOffer) { w.Offer = "" })},
		{"a handle of 3 bytes", readHandle, handle(func(w *wireJoinHandle) { w.Handle = "ABC" })},
		{"a handle with an escape", readHandle, handle(func(w *wireJoinHandle) { w.Handle = "\x1b[8m" })},
		{"a handle that expires at the epoch", readHandle, handle(func(w *wireJoinHandle) { w.Expires = 0 })},
		{"an ended code with an answer", readAnswer, answer(func(w *wireJoinAnswer) { w.Ended = true })},
		{"an empty answer", readAnswer, answer(func(w *wireJoinAnswer) { w.Answer = "" })},
		{"a Yb over 32 bytes", readAnswer, answer(func(w *wireJoinAnswer) { w.YB = b64(JoinYSize + 1) })},
		{"a Tb over 64 bytes", readAnswer, answer(func(w *wireJoinAnswer) { w.TB = b64(JoinTagSize + 1) })},
		{"a refusal with a Ta", readOutcome, outcome(func(w *wireJoinOutcome) { w.Refused = true })},
		{"a Ta of 63 bytes", readOutcome, outcome(func(w *wireJoinOutcome) { w.TA = b64(JoinTagSize - 1) })},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.read(c.file); !errors.Is(err, ErrJoinFile) {
				t.Errorf("the reader took %s: %v; want ErrJoinFile", c.file, err)
			}
		})
	}
}

func TestJoinFilesAtTheirLongestFitTheirCaps(t *testing.T) {
	full := func(n int) []byte { return bytes.Repeat([]byte{0xff}, n) }
	sid := full(JoinSIDSize)
	for _, c := range []struct {
		kind  JoinKind
		write func() ([]byte, error)
		cap   int
	}{
		{KindJoinOffer, func() ([]byte, error) {
			return EncodeJoinOffer(JoinOffer{CoordinatorPin: "ca-sha256:" + strings.Repeat("0", 64), CoordinatorURL: strings.Repeat("u", maxJoinURL),
				Offer: full(maxJoinOffer), SID: sid, YA: full(JoinYSize)})
		}, JoinOfferCap},
		{KindJoinHandle, func() ([]byte, error) {
			return EncodeJoinHandle(JoinHandle{Expires: 1<<53 - 1, Handle: "ZZZZ", SID: sid})
		}, JoinHandleCap},
		{KindJoinAnswer, func() ([]byte, error) {
			return EncodeJoinAnswer(JoinAnswer{Answer: full(maxJoinAnswer), TB: full(JoinTagSize), YB: full(JoinYSize), SID: sid})
		}, JoinAnswerCap},
		{KindJoinOutcome, func() ([]byte, error) { return EncodeJoinOutcome(JoinOutcome{SID: sid, TA: full(JoinTagSize)}) }, JoinOutcomeCap},
	} {
		t.Run(string(c.kind), func(t *testing.T) {
			b, err := c.write()
			if err != nil || len(b) > c.cap {
				t.Errorf("the longest %s file is %d bytes (%v), over its cap of %d or refused", c.kind, len(b), err, c.cap)
			}
		})
	}
}
