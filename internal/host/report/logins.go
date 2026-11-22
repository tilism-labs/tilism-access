package report

import (
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Line is 1 line of sshd's log. At is when it was logged, in microseconds since the epoch, and Text is what follows the
// time: "host program[pid]: message".
type Line struct {
	At   int64
	Text string
}

// Cursor is where a [Reader] stopped reading, and exactly one source's fields are set. The zero Cursor is none, which
// [Reader.Read] refuses.
type Cursor struct {
	Journal       string
	Inode, Offset uint64
}

// Lines are what a [Reader] read from the host's login log, and the cursor that follows them. Whether they prove a login
// is decided by the Reader alone.
type Lines struct {
	proof   bool
	Lines   []Line
	End     Cursor
	skipped int
}

// LoginState is what apply keeps between runs for the login report, and writes after the report is durable in the
// outbox. A crash between the two repeats the report, which the coordinator counts once.
type LoginState struct {
	// Cursor is where the last run stopped reading. A new host starts it at enrolment with [Reader.Start], so that the
	// log's history is not reported as new logins.
	Cursor Cursor
	// Seq and LastTS are the number and the ts of the last login report written, 0 for none, and ClaimSeq is the number
	// of the last claim report. Claim reports are numbered apart, since a shared number would leave holes in the login
	// reports' chain.
	Seq, LastTS, ClaimSeq uint64
}

type Built struct {
	Payload []byte
	// Claims says that Payload is a claim report. The lines of a source that a local process can write are claims
	// only: they never reach a login report, so they mark no certificate used and clear no alarm.
	Claims bool
	Seq    uint64
	// State is what apply keeps once Payload is written, or at once when Payload is nil.
	State LoginState
	// Lost counts what the report leaves out: a line that named a login that the format cannot carry, and what the
	// [Reader] passed over. Apply shows it as [Applied.LoginsLost].
	Lost int
}

// certLogin is what sshd logs for every certificate login at its default log level. It is anchored on both ends, so a line that holds the words in another
// place, such as in a user name, is none.
var certLogin = regexp.MustCompile(`^\S+ (?:sshd|sshd-session)(?:\[\d+\])?: Accepted publickey for (\S+) from (\S+) port (\d+) ssh2: \S+-CERT (SHA256:\S+) ID (.*) \(serial (\d+)\) CA \S+ (SHA256:\S+)$`)

// BuildLogins builds a login report for lines that prove, and otherwise a claim report, each numbered in its own
// sequence. The state's cursor is the end of the lines, and no line's own time is read for it, since a sender can
// choose that time.
func BuildLogins(host string, st LoginState, ls Lines, now time.Time) (Built, error) {
	if !bundle.ValidServer(host) {
		return Built{}, fmt.Errorf("report: %q is not a host name", host)
	}
	b := Built{State: st, Lost: ls.skipped}
	b.State.Cursor = ls.End
	var found []hostreport.Login
	for _, l := range ls.Lines {
		m := certLogin.FindStringSubmatch(l.Text)
		if m == nil {
			continue
		}
		login, ok := loginOf(host, l.At, m)
		if !ok {
			b.Lost++
			continue
		}
		found = append(found, login)
	}
	if len(found) == 0 {
		return b, nil
	}
	ts := uint64(max(now.Unix(), 0))
	if !ls.proof {
		b.Claims = true
		b.Seq, b.State.ClaimSeq = st.ClaimSeq+1, st.ClaimSeq+1
		r := hostreport.ClaimReport{Claims: bundle.NewList(found...), Host: host, TS: ts}
		return b.withPayload(encodeChecked("claim report", &r, hostreport.DecodeClaims))
	}
	r := hostreport.LoginReport{Host: host, Logins: bundle.NewList(found...), Seq: st.Seq + 1, TS: ts}
	if st.Seq > 0 {
		r.PrevNonEmpty, r.PrevNonEmptyTS = st.Seq, st.LastTS
	}
	b.Seq, b.State.Seq, b.State.LastTS = r.Seq, r.Seq, ts
	return b.withPayload(encodeChecked("login report", &r, hostreport.DecodeLogins))
}

// withPayload is b with the report that was built, or no [Built] at all when the build failed, so that a caller cannot
// keep the state of a report that does not exist.
func (b Built) withPayload(raw []byte, err error) (Built, error) {
	if err != nil {
		return Built{}, err
	}
	b.Payload = raw
	return b, nil
}

func loginOf(host string, at int64, m []string) (hostreport.Login, bool) {
	port, perr := strconv.ParseUint(m[3], 10, 64)
	serial, serr := strconv.ParseUint(m[6], 10, 64)
	sec := uint64(max(at, 0) / 1e6)
	l := hostreport.Login{At: sec, CA: m[7], CertFP: m[4], From: m[2], KeyID: m[5], Port: port, Serial: serial, User: m[1]}
	if perr != nil || serr != nil {
		return l, false
	}
	_, err := encodeChecked("claim", &hostreport.ClaimReport{Claims: bundle.NewList(l), Host: host}, hostreport.DecodeClaims)
	return l, err == nil
}
