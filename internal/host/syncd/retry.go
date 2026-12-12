//go:build unix

package syncd

import (
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
)

// backoff is the wait after a run of failures: t.backoff after the first, doubled after each one after it up to
// t.maxBackoff, and none once a try succeeds. Each kind of outbox report keeps its own, so a report that keeps failing
// holds back only its own kind.
type backoff struct {
	wait  time.Duration
	until time.Time
}

func (b *backoff) failed(now time.Time, t timing) time.Duration {
	return b.grow(now, t.backoff, t.maxBackoff)
}

func (b *backoff) grow(now time.Time, first, most time.Duration) time.Duration {
	b.wait = min(max(2*b.wait, first), most)
	b.until = now.Add(b.wait)
	return b.wait
}

func (b *backoff) succeeded() { *b = backoff{} }

func (b *backoff) ready(now time.Time) bool { return !now.Before(b.until) }

// coordinatorSaid reports whether err is the coordinator's own answer with one of codes. A code that the client made,
// such as the invalid_argument of a response that does not decode, is not, so sync cannot take its own decode failure
// for a refusal.
func coordinatorSaid(err error, codes ...connect.Code) bool {
	ce, ok := wire.Verdict(err)
	return ok && slices.Contains(codes, ce.Code())
}

// failureLevel is Info for the coordinator's unauthenticated to a server that holds a pending join, since that refusal is
// the wait for the owner's publish, and Warn for every other failure.
func (s *syncd) failureLevel(err error) slog.Level {
	if !coordinatorSaid(err, connect.CodeUnauthenticated) {
		return slog.LevelWarn
	}
	if o, oerr := s.side.JoinOutcome(); oerr == nil && !o.Refused {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}

const maxLogText = 512

// logText is err's text as sync logs it: at most maxLogText bytes, with every byte that is not printable ASCII, and the
// quote and the backslash, escaped as \xNN. A coordinator's refusal text is bounded only by the response cap, and an
// unclipped log line would let a coordinator push sshd's history out of the journal.
func logText(err error) string {
	const cut = "..."
	s := err.Error()
	var b strings.Builder
	keep := 0
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			const hex = "0123456789abcdef"
			b.WriteString(`\x`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xf])
		} else {
			b.WriteByte(c)
		}
		if b.Len() > maxLogText {
			return b.String()[:keep] + cut
		}
		if b.Len() <= maxLogText-len(cut) {
			keep = b.Len()
		}
	}
	return b.String()
}
