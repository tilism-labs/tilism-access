//go:build unix

package syncd

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTheBackoffDoublesFrom5To60SecondsAndASuccessResetsIt(t *testing.T) {
	var b backoff
	now := time.Unix(1_900_000_000, 0)
	for i, step := range []struct {
		ok   bool
		wait time.Duration
	}{
		{false, 5 * time.Second}, {false, 10 * time.Second}, {false, 20 * time.Second}, {false, 40 * time.Second},
		{false, 60 * time.Second}, {false, 60 * time.Second}, {true, 0}, {false, 5 * time.Second},
	} {
		if step.ok {
			b.succeeded()
			if !b.ready(now) {
				t.Errorf("step %d: a success left a wait", i+1)
			}
			continue
		}
		if got := b.failed(now, defaultTiming); got != step.wait || b.ready(now.Add(got-time.Nanosecond)) || !b.ready(now.Add(got)) {
			t.Errorf("step %d: the wait is %v, want %v and ready only once it has run out", i+1, got, step.wait)
		}
	}
}

func TestLogTextIsClippedAndEscaped(t *testing.T) {
	for _, c := range []struct {
		name, text, want string
	}{
		{"printable text", `unavailable: no route`, `unavailable: no route`},
		{"a control byte, a quote and a byte over 0x7e", "a\nb\"c\xffd", `a\x0ab\x22c\xffd`},
		{"text over 512 bytes", strings.Repeat("x", 600), strings.Repeat("x", maxLogText-3) + "..."},
		{"escapes over 512 bytes", strings.Repeat("\x00", 200), strings.Repeat(`\x00`, (maxLogText-3)/4) + "..."},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := logText(errors.New(c.text)); got != c.want {
				t.Errorf("logText gave %q, want %q", got, c.want)
			}
		})
	}
}
