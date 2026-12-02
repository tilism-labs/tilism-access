//go:build unix

package syncd

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTheBackoffDoublesFromItsFirstWaitTo60SecondsAndASuccessResetsIt(t *testing.T) {
	const s = time.Second
	cases := []struct {
		name  string
		fail  func(b *backoff, now time.Time) time.Duration
		waits []time.Duration
	}{
		{name: "the rounds' backoff", fail: func(b *backoff, now time.Time) time.Duration { return b.failed(now, defaultTiming) },
			waits: []time.Duration{5 * s, 10 * s, 20 * s, 40 * s, 60 * s, 60 * s, 0, 5 * s}},
		{name: "the join relay's backoff",
			fail: func(b *backoff, now time.Time) time.Duration {
				return b.grow(now, defaultTiming.joinBackoff, defaultTiming.joinMaxBackoff)
			},
			waits: []time.Duration{2 * s, 4 * s, 8 * s, 16 * s, 32 * s, 60 * s, 60 * s, 0, 2 * s}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b backoff
			now := time.Unix(1_900_000_000, 0)
			for i, want := range tc.waits {
				if want == 0 {
					b.succeeded()
					if !b.ready(now) {
						t.Errorf("step %d: a success left a wait", i+1)
					}
					continue
				}
				if got := tc.fail(&b, now); got != want || b.ready(now.Add(got-time.Nanosecond)) || !b.ready(now.Add(got)) {
					t.Errorf("step %d: the wait is %v, want %v and ready only once it has run out", i+1, got, want)
				}
			}
		})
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
