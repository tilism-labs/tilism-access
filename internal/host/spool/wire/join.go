package wire

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// The 4 kinds of a server join's spool files, each of its own format and cap. Every file names its code by its sid, which
// join holds to the code that it shows, so that a file of an earlier code is never taken for the current one.
type JoinKind string

const (
	KindJoinOffer   JoinKind = "join-offer"
	KindJoinHandle  JoinKind = "join-handle"
	KindJoinAnswer  JoinKind = "join-answer"
	KindJoinOutcome JoinKind = "join-outcome"
)

// The sizes of the join's values. The offer's and the answer's caps are hostanchor's MaxOffer and MaxAnswer, which a test
// holds these to, since this package may not link hostanchor (it brings net/netip into apply's spool).
const (
	JoinSIDSize    = 16
	JoinYSize      = 32
	JoinTagSize    = 64
	JoinHandleSize = 4
	// joinCodeAlphabet is the pairing code alphabet, copied from pkg/agentdoc's InCodeAlphabet because agentdoc links net
	// and this package may not. A test holds this copy to it.
	joinCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	maxJoinOffer     = 8 << 10
	maxJoinAnswer    = 80 << 10
	maxJoinURL       = 512
	maxJoinPin       = len("ca-sha256:") + 64
)

// The caps of the 4 files: each value in base64 at its longest, the strings at their longest, and the frame with every value
// empty. The frame's numbers are 16 digits, the most that canon writes.
const (
	JoinOfferCap   = (maxJoinOffer+2)/3*4 + maxJoinURL + maxJoinPin + sid64 + y64 + joinOfferFrame
	JoinHandleCap  = JoinHandleSize + sid64 + joinHandleFrame
	JoinAnswerCap  = (maxJoinAnswer+2)/3*4 + sid64 + tag64 + y64 + joinAnswerFrame
	JoinOutcomeCap = sid64 + tag64 + joinOutcomeFrame

	sid64 = (JoinSIDSize + 2) / 3 * 4
	y64   = (JoinYSize + 2) / 3 * 4
	tag64 = (JoinTagSize + 2) / 3 * 4

	joinOfferFrame   = len(`{"coordinator_pin":"","coordinator_url":"","kind":"join-offer","offer":"","sid":"","v":1,"ya":""}`)
	joinHandleFrame  = len(`{"expires":9007199254740991,"handle":"","kind":"join-handle","sid":"","v":1}`)
	joinAnswerFrame  = len(`{"answer":"","ended":true,"kind":"join-answer","sid":"","tb":"","v":1,"yb":""}`)
	joinOutcomeFrame = len(`{"kind":"join-outcome","refused":true,"sid":"","ta":"","v":1}`)
)

// ErrJoinFile wraps every reason that bytes are not a join file of the kind that was asked for. When canon refused them, its
// sentinel is wrapped too.
var ErrJoinFile = errors.New("not a v1 join file")

// JoinOffer is message 1 as apply writes it for sync, with the coordinator that sync registers it with, which the
// answer's anchor must name.
type JoinOffer struct {
	CoordinatorPin, CoordinatorURL string
	Offer, SID, YA                 []byte
}

// JoinHandle is what sync writes once RegisterHostJoin has stored message 1. Its expires is the coordinator's end of the
// record in Unix seconds, which apply does not trust.
type JoinHandle struct {
	Expires int64
	Handle  string
	SID     []byte
}

// JoinAnswer is what sync writes when GetHostJoinAnswer ends a wait for the code: message 2 (Yb, the answer's bytes and
// Tb) or Ended, exactly 1 of the 2. Ended ends the code before the confirm and the pending join after it, but a later
// not_found never writes Ended and leaves the pending join to the server's clock.
type JoinAnswer struct {
	Answer, TB, YB []byte
	Ended          bool
	SID            []byte
}

// JoinOutcome is message 3 as apply writes it for sync: Ta, or Refused, exactly 1 of the 2.
type JoinOutcome struct {
	Refused bool
	SID, TA []byte
}

type wireJoinOffer struct {
	CoordinatorPin string `bundle:"coordinator_pin"`
	CoordinatorURL string `bundle:"coordinator_url"`
	Kind           string `bundle:"kind"`
	Offer          string `bundle:"offer"`
	SID            string `bundle:"sid"`
	V              uint64 `bundle:"v"`
	YA             string `bundle:"ya"`
}

type wireJoinHandle struct {
	Expires int64  `bundle:"expires"`
	Handle  string `bundle:"handle"`
	Kind    string `bundle:"kind"`
	SID     string `bundle:"sid"`
	V       uint64 `bundle:"v"`
}

type wireJoinAnswer struct {
	Answer string `bundle:"answer,omitempty"`
	Ended  bool   `bundle:"ended,omitempty"`
	Kind   string `bundle:"kind"`
	SID    string `bundle:"sid"`
	TB     string `bundle:"tb,omitempty"`
	V      uint64 `bundle:"v"`
	YB     string `bundle:"yb,omitempty"`
}

type wireJoinOutcome struct {
	Kind    string `bundle:"kind"`
	Refused bool   `bundle:"refused,omitempty"`
	SID     string `bundle:"sid"`
	TA      string `bundle:"ta,omitempty"`
	V       uint64 `bundle:"v"`
}

func joinLimits(max int) canon.Limits {
	return canon.Limits{MaxBytes: max, MaxDepth: 1, MaxKey: len("coordinator_pin"), MaxString: max, MaxEntries: 7, MaxValues: 8, MaxHeld: 2*max + 4<<10}
}

func badJoin(k JoinKind, format string, a ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrJoinFile, k, fmt.Sprintf(format, a...))
}

func decodeJoin[W any](raw []byte, k JoinKind, max int, kindOf func(W) (string, uint64)) (W, error) {
	var w W
	if len(raw) > max {
		return w, badJoin(k, "%d bytes, over the %d of the file", len(raw), max)
	}
	if _, err := canon.Decode(raw, joinLimits(max), &w); err != nil {
		return w, fmt.Errorf("%w: %s: %w", ErrJoinFile, k, err)
	}
	switch kind, v := kindOf(w); {
	case v != 1:
		return w, badJoin(k, "v is not 1")
	case kind != string(k):
		return w, badJoin(k, "the file is of another kind")
	}
	return w, nil
}

// joinBytes is s as the n bytes of a fixed-size value, or of 1 to n bytes when n is negative.
func joinBytes(k JoinKind, field, s string, n int) ([]byte, error) {
	b, err := Unbase64(s)
	switch {
	case err != nil:
		return nil, badJoin(k, "%s: %v", field, err)
	case n > 0 && len(b) != n:
		return nil, badJoin(k, "%s is %d bytes, not %d", field, len(b), n)
	case n < 0 && (len(b) == 0 || len(b) > -n):
		return nil, badJoin(k, "%s is %d bytes, not 1 to %d", field, len(b), -n)
	}
	return b, nil
}

// reread holds the bytes that an encoder made to its decoder, so that no writer makes a file that its reader refuses.
func reread[T any](raw []byte, err error, decode func([]byte) (T, error)) ([]byte, error) {
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJoinFile, err)
	}
	if _, err := decode(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

var enc = base64.StdEncoding.EncodeToString

func EncodeJoinOffer(o JoinOffer) ([]byte, error) {
	raw, err := canon.Encode(&wireJoinOffer{CoordinatorPin: o.CoordinatorPin, CoordinatorURL: o.CoordinatorURL, Kind: string(KindJoinOffer),
		Offer: enc(o.Offer), SID: enc(o.SID), V: 1, YA: enc(o.YA)})
	return reread(raw, err, ParseJoinOffer)
}

// ParseJoinOffer reads message 1's file, at most [JoinOfferCap] bytes, holding each field to its size. It does not read
// the offer or the coordinator, which their own packages own.
func ParseJoinOffer(raw []byte) (JoinOffer, error) {
	w, err := decodeJoin(raw, KindJoinOffer, JoinOfferCap, func(w wireJoinOffer) (string, uint64) { return w.Kind, w.V })
	if err != nil {
		return JoinOffer{}, err
	}
	switch {
	case w.CoordinatorURL == "" || len(w.CoordinatorURL) > maxJoinURL:
		return JoinOffer{}, badJoin(KindJoinOffer, "coordinator_url is not 1 to %d bytes", maxJoinURL)
	case w.CoordinatorPin == "" || len(w.CoordinatorPin) > maxJoinPin:
		return JoinOffer{}, badJoin(KindJoinOffer, "coordinator_pin is not 1 to %d bytes", maxJoinPin)
	}
	o := JoinOffer{CoordinatorPin: w.CoordinatorPin, CoordinatorURL: w.CoordinatorURL}
	if o.SID, err = joinBytes(KindJoinOffer, "sid", w.SID, JoinSIDSize); err != nil {
		return JoinOffer{}, err
	}
	if o.YA, err = joinBytes(KindJoinOffer, "ya", w.YA, JoinYSize); err != nil {
		return JoinOffer{}, err
	}
	if o.Offer, err = joinBytes(KindJoinOffer, "offer", w.Offer, -maxJoinOffer); err != nil {
		return JoinOffer{}, err
	}
	return o, nil
}

func EncodeJoinHandle(h JoinHandle) ([]byte, error) {
	raw, err := canon.Encode(&wireJoinHandle{Expires: h.Expires, Handle: h.Handle, Kind: string(KindJoinHandle), SID: enc(h.SID), V: 1})
	return reread(raw, err, ParseJoinHandle)
}

// ParseJoinHandle reads the handle's file, at most [JoinHandleCap] bytes. The handle is shown on root's terminal, so it
// must be 4 characters of the pairing code alphabet and no other byte.
func ParseJoinHandle(raw []byte) (JoinHandle, error) {
	w, err := decodeJoin(raw, KindJoinHandle, JoinHandleCap, func(w wireJoinHandle) (string, uint64) { return w.Kind, w.V })
	if err != nil {
		return JoinHandle{}, err
	}
	switch {
	case len(w.Handle) != JoinHandleSize:
		return JoinHandle{}, badJoin(KindJoinHandle, "the handle is not %d bytes", JoinHandleSize)
	case strings.ContainsFunc(w.Handle, func(r rune) bool { return !strings.ContainsRune(joinCodeAlphabet, r) }):
		return JoinHandle{}, badJoin(KindJoinHandle, "the handle is not in the code alphabet")
	case w.Expires <= 0:
		return JoinHandle{}, badJoin(KindJoinHandle, "expires is not after the epoch")
	}
	sid, err := joinBytes(KindJoinHandle, "sid", w.SID, JoinSIDSize)
	if err != nil {
		return JoinHandle{}, err
	}
	return JoinHandle{Expires: w.Expires, Handle: w.Handle, SID: sid}, nil
}

func EncodeJoinAnswer(a JoinAnswer) ([]byte, error) {
	w := wireJoinAnswer{Ended: a.Ended, Kind: string(KindJoinAnswer), SID: enc(a.SID), V: 1}
	if !a.Ended {
		w.Answer, w.TB, w.YB = enc(a.Answer), enc(a.TB), enc(a.YB)
	}
	raw, err := canon.Encode(&w)
	return reread(raw, err, ParseJoinAnswer)
}

// ParseJoinAnswer reads the answer's file, at most [JoinAnswerCap] bytes: ended alone, or an answer, a Yb of at most
// [JoinYSize] bytes and a Tb of at most [JoinTagSize] bytes. An empty or oversize field is refused as [ErrJoinFile]. A
// shorter Yb or Tb is left to the PAKE, which refuses it as Point or Confirm.
func ParseJoinAnswer(raw []byte) (JoinAnswer, error) {
	w, err := decodeJoin(raw, KindJoinAnswer, JoinAnswerCap, func(w wireJoinAnswer) (string, uint64) { return w.Kind, w.V })
	if err != nil {
		return JoinAnswer{}, err
	}
	a := JoinAnswer{Ended: w.Ended}
	if a.SID, err = joinBytes(KindJoinAnswer, "sid", w.SID, JoinSIDSize); err != nil {
		return JoinAnswer{}, err
	}
	if w.Ended {
		if w.Answer != "" || w.TB != "" || w.YB != "" {
			return JoinAnswer{}, badJoin(KindJoinAnswer, "an ended code has no answer")
		}
		return a, nil
	}
	if a.Answer, err = joinBytes(KindJoinAnswer, "answer", w.Answer, -maxJoinAnswer); err != nil {
		return JoinAnswer{}, err
	}
	if a.YB, err = joinBytes(KindJoinAnswer, "yb", w.YB, -JoinYSize); err != nil {
		return JoinAnswer{}, err
	}
	if a.TB, err = joinBytes(KindJoinAnswer, "tb", w.TB, -JoinTagSize); err != nil {
		return JoinAnswer{}, err
	}
	return a, nil
}

func EncodeJoinOutcome(o JoinOutcome) ([]byte, error) {
	w := wireJoinOutcome{Kind: string(KindJoinOutcome), Refused: o.Refused, SID: enc(o.SID), V: 1}
	if !o.Refused {
		w.TA = enc(o.TA)
	}
	raw, err := canon.Encode(&w)
	return reread(raw, err, ParseJoinOutcome)
}

// ParseJoinOutcome reads message 3's file: canonical, of its kind, at most [JoinOutcomeCap] bytes, a sid of its size, and
// exactly 1 of refused and a Ta of its size.
func ParseJoinOutcome(raw []byte) (JoinOutcome, error) {
	w, err := decodeJoin(raw, KindJoinOutcome, JoinOutcomeCap, func(w wireJoinOutcome) (string, uint64) { return w.Kind, w.V })
	if err != nil {
		return JoinOutcome{}, err
	}
	o := JoinOutcome{Refused: w.Refused}
	if o.SID, err = joinBytes(KindJoinOutcome, "sid", w.SID, JoinSIDSize); err != nil {
		return JoinOutcome{}, err
	}
	switch {
	case w.Refused && w.TA != "":
		return JoinOutcome{}, badJoin(KindJoinOutcome, "a refusal has no ta")
	case w.Refused:
		return o, nil
	}
	if o.TA, err = joinBytes(KindJoinOutcome, "ta", w.TA, JoinTagSize); err != nil {
		return JoinOutcome{}, err
	}
	return o, nil
}
