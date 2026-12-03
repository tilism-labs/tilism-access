package console

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// Every line is at most maxLine bytes, its newline included, and a run's whole stdout at most maxOutput. Every line before the
// final one leaves maxLine bytes for it, so a run always has room to end.
const (
	maxLine   = 4096
	maxOutput = 32768
)

const (
	version     = 1
	answerYes   = "yes"
	lastWrong   = "wrong"
	lastTypo    = "unreadable"
	stageOrigin = "new-origin"
	stageCode   = "code"
	stageSigned = "signed"
	stageDone   = "done"
	stageStop   = "stop"
)

// errOutputFull is a question that would leave no room in the run's stdout for its final line, which only many entries that
// are not codes reach.
var errOutputFull = errors.New("console: so many entries were not codes that the sign-in's output reached its bound, so it ended and nothing was signed")

var stops = []struct {
	err error
	id  string
}{
	{ErrRefused, "refused"},
	{ErrTwoBrowsers, "two-browsers"},
	{ErrCodesDiffer, "codes-mismatch"},
	{ErrMoved, "console-moved"},
	{ErrDeclined, "declined"},
	{signer.ErrDeclined, "declined"},
	{ErrTimeout, "timeout"},
	{ErrCancelled, "cancelled"},
}

func stopID(err error) string {
	for _, s := range stops {
		if errors.Is(err, s.err) {
			return s.id
		}
	}
	return "other"
}

type (
	originLine struct {
		V        int     `json:"v"`
		Stage    string  `json:"stage"`
		Origin   string  `json:"origin"`
		Previous *string `json:"previous"`
	}
	codeLine struct {
		V         int     `json:"v"`
		Stage     string  `json:"stage"`
		Origin    string  `json:"origin"`
		Tenant    string  `json:"tenant"`
		Service   string  `json:"service"`
		Path      string  `json:"path"`
		Lifetime  int64   `json:"lifetime_seconds"`
		ExpiresIn int64   `json:"expires_in_seconds"`
		TriesLeft int     `json:"tries_left"`
		Last      *string `json:"last"`
	}
	signedLine struct {
		V      int    `json:"v"`
		Stage  string `json:"stage"`
		Origin string `json:"origin"`
		Path   string `json:"path"`
	}
	doneLine struct {
		V              int    `json:"v"`
		Stage          string `json:"stage"`
		Origin         string `json:"origin"`
		Path           string `json:"path"`
		AnotherBrowser bool   `json:"another_browser"`
	}
	stopLine struct {
		V     int    `json:"v"`
		Stage string `json:"stage"`
		Stop  string `json:"stop"`
		// Origin is null on a stop before the run has read a Console origin from the verified head.
		Origin *string `json:"origin"`
		Path   string  `json:"path"`
	}
)

// Lines is the [Prompter] of `tilism console --json`: it writes each question as 1 JSON line on out, takes each answer as
// 1 line of answers, and never shows a code. Now is the clock of `expires_in_seconds`.
type Lines struct {
	answers *Answers
	out     io.Writer
	now     func() time.Time

	mu      sync.Mutex
	written int
}

func NewLines(answers *Answers, out io.Writer, now func() time.Time) *Lines {
	return &Lines{answers: answers, out: out, now: now}
}

// NewConsole writes `new-origin` and reads its answer, which is a yes only when it is exactly `yes`.
func (l *Lines) NewConsole(ctx context.Context, pinned, site string) (bool, error) {
	line := originLine{V: version, Stage: stageOrigin, Origin: site}
	if pinned != "" {
		line.Previous = &pinned
	}
	if err := l.write(line, false); err != nil {
		return false, err
	}
	answer, err := l.answers.next(ctx)
	if err != nil {
		return false, err
	}
	return string(answer) == answerYes, nil
}

func (l *Lines) Opened(string, time.Time) {}

// Code writes `code` and reads the entry. `last` is null at the first question, `unreadable` after a typo, which leaves
// `tries_left` as it was, and `wrong` after an entry that differs.
func (l *Lines) Code(ctx context.Context, ask CodeAsk) ([]byte, error) {
	line := codeLine{
		V: version, Stage: stageCode, Origin: ask.Purpose.Site, Tenant: ask.Purpose.Tenant, Service: ask.Purpose.Service,
		Path: ask.Purpose.Path, Lifetime: int64(ask.Purpose.Life / time.Second), ExpiresIn: max(0, int64(ask.Until.Sub(l.now())/time.Second)),
		TriesLeft: ask.TriesLeft,
	}
	switch ask.Again {
	case AskFirst:
	case AskAfterTypo:
		line.Last = ptr(lastTypo)
	case AskAfterMismatch:
		line.Last = ptr(lastWrong)
	}
	if err := l.write(line, false); err != nil {
		return nil, err
	}
	return l.answers.next(ctx)
}

// Touch writes nothing, because the signer's own approval describes the sign-in.
func (l *Lines) Touch(Purpose, func(string) string) {}

// Signed writes `signed`. A line that can't be written leaves the run to end at [Lines.End], which says so.
func (l *Lines) Signed(p Purpose, _ time.Time) {
	_ = l.write(signedLine{V: version, Stage: stageSigned, Origin: p.Site, Path: p.Path}, false)
}

// End writes the run's 1 final line: `done` for a nil err, with `another_browser`, and otherwise `stop` with the id of err. It
// returns an error only for a line that can't be written.
func (l *Lines) End(r Result, err error) error {
	if err == nil {
		return l.write(doneLine{V: version, Stage: stageDone, Origin: r.Site, Path: r.Path, AnotherBrowser: r.AnotherBrowser}, true)
	}
	line := stopLine{V: version, Stage: stageStop, Stop: stopID(err), Path: r.Path}
	if r.Site != "" {
		line.Origin = &r.Site
	}
	return l.write(line, true)
}

// Printed reports whether any line was written, so that a run that meets a busy lock or a locked key before its first line
// prints none and exits 75 or 77.
func (l *Lines) Printed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.written > 0
}

// write writes doc as 1 line, or returns [errOutputFull] and writes nothing when a line passes [maxLine] bytes or the run
// passes [maxOutput], less maxLine for a line that is not final.
func (l *Lines) write(doc any, final bool) error {
	var raw bytes.Buffer
	if err := jsondoc.Write(&raw, doc); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	room := maxOutput - l.written
	if !final {
		room -= maxLine
	}
	if raw.Len() > maxLine || raw.Len() > room {
		return errOutputFull
	}
	n, err := l.out.Write(raw.Bytes())
	l.written += n
	return err
}

func ptr(s string) *string { return &s }
