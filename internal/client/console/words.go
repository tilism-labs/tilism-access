package console

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

// Words is the [Prompter] of the terminal's `tilism console [--path PATH]`: it asks the questions in sentences on out, which
// is stderr, takes each answer as 1 typed line, and never shows the device's own code.
type Words struct {
	answers *Answers
	out     io.Writer
}

func NewWords(answers *Answers, out io.Writer) *Words { return &Words{answers: answers, out: out} }

// NewConsole names both origins and asks for a y or yes, and anything else is a no.
func (w *Words) NewConsole(ctx context.Context, pinned, site string) (bool, error) {
	if pinned == "" {
		w.say("This device has signed no browser in to a Console yet. Your policy names the Console at %s. Sign in to it? [y/N] ", site)
	} else {
		w.say("This device last signed a browser in to the Console at %s, and your policy now names the Console at %s. Sign in to %s? [y/N] ", pinned, site, site)
	}
	answer, err := w.answers.next(ctx)
	if err != nil {
		return false, err
	}
	a := strings.ToLower(strings.TrimSpace(string(answer)))
	return a == "y" || a == "yes", nil
}

func (w *Words) Opened(site string, until time.Time) {
	w.say("Your browser opened the Console at %s. Sign in there, and then type here the code that it shows. This waits until %s.\n", site, publish.Clock(until))
}

func (w *Words) Code(ctx context.Context, ask CodeAsk) ([]byte, error) {
	switch ask.Again {
	case AskFirst:
	case AskAfterTypo:
		w.say("That is not a code, which is 8 letters and digits with a hyphen in the middle or none. It is not counted.\n")
	case AskAfterMismatch:
		w.say("That is not the code that your browser shows. %d more that don't match end the sign-in.\n", ask.TriesLeft)
	}
	w.say("Type the code that your browser shows: ")
	return w.answers.next(ctx)
}

func (w *Words) Touch(p Purpose, asking func(what string) string) {
	w.say("%s\n", asking(fmt.Sprintf("1 browser in to the Console at %s, for the account %s on %s, opening %s, with a sign-in that lasts %s",
		p.Site, p.Tenant, p.Service, p.Path, lifetime(p.Life))))
}

func (w *Words) Signed(p Purpose, until time.Time) {
	w.say("Your browser is signed in to the Console at %s. Tilism Access listens until %s in case another browser asks for the same sign-in, and Ctrl-C stops it.\n", p.Site, publish.Clock(until))
}

// Report is the terminal's end of a sign-in that worked, on stdout: that the browser was signed in, and that another browser
// may hold a session when one came after it.
func Report(out io.Writer, r Result) {
	_, _ = fmt.Fprintf(out, "Signed in to the Console at %s.\n", r.Site)
	if r.AnotherBrowser {
		_, _ = fmt.Fprintf(out, "Another browser asked for the same sign-in after yours, so it may hold a Console session too. If it wasn't yours, end that session in the Console.\n")
	}
}

func (w *Words) say(format string, args ...any) { _, _ = fmt.Fprintf(w.out, format, args...) }

func lifetime(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return fmt.Sprintf("%d seconds", d/time.Second)
}
