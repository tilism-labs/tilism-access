package report

import (
	"fmt"
	"regexp"
	"strconv"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Line is 1 line of sshd's log. At is when it was logged, in microseconds since the epoch, and Text is what follows the
// time: "host program[pid]: message".
type Line struct {
	At   int64
	Text string
}

// Cursor is where a [Reader] stopped reading, and the zero Cursor is none, which [Reader.Read] refuses. An inode and an
// offset can pass 2^53-1, so state/logins.json writes them as decimal strings.
type Cursor struct {
	Journal string `bundle:"journal,omitempty"`
	Inode   uint64 `bundle:"inode,omitempty,decimal"`
	Offset  uint64 `bundle:"offset,omitempty,decimal"`
}

// Lines are what a [Reader] read from the host's login log, and the cursor that follows them. Whether they prove a login
// is decided by the Reader alone.
type Lines struct {
	proof   bool
	Lines   []Line
	End     Cursor
	skipped uint64
	// full is that a journal read printed at least [hostreport.MaxBatch] lines, so more may wait past End. It is "at
	// least" because a message with a continuation line prints more lines than entries.
	full bool
}

func (ls Lines) lastAt() int64 {
	if n := len(ls.Lines); n > 0 {
		return ls.Lines[n-1].At
	}
	return 0
}

// LoginState is state/logins.json, which [LoginStep] writes after the report is durable in the outbox. After a crash
// between the two, the next run takes the number and the ts of the newest report in the outbox, so that it never writes
// a number again with other bytes.
type LoginState struct {
	// Cursor is where the last run stopped reading. A host with no state starts it with [Reader.Start] and reads nothing
	// in that run, so that the log's history is not reported as new logins.
	Cursor Cursor `bundle:"cursor"`
	// Seq and LastTS are the number and the ts of the last login report written, 0 for none, and ClaimSeq is the number
	// of the last claim report. Claim reports are numbered apart, since a shared number would leave holes in the login
	// reports' chain.
	Seq      uint64 `bundle:"seq,omitempty"`
	LastTS   uint64 `bundle:"last_ts,omitempty"`
	ClaimSeq uint64 `bundle:"claim_seq,omitempty"`
	// Lost is the loss that the next login report carries in its lost, left here only by a cursor that the step could
	// not follow. The state that any batch leaves holds 0, so a loss is in 1 report and in no other.
	Lost uint64 `bundle:"lost,omitempty"`
	// Unshown counts the same losses for the login notice of the applied report. Only [Reported] takes it away, once an
	// applied report that shows it is durable, so that a run which writes no applied report hides none.
	Unshown uint64 `bundle:"unshown,omitempty"`
}

// LoginRun is what 1 login step found, from which the applied report of the same run is built. Its zero value is a step
// that read nothing, which gives no cap login-proof.
type LoginRun struct {
	Seq         uint64
	Read, Proof bool
	Unshown     uint64
	// Full is that the last batch stopped at [hostreport.MaxBatch] journal lines, so more may wait, and Last is the
	// journal time of that batch's last line, in microseconds, 0 for none.
	Full bool
	Last int64
	Err  error
}

type Built struct {
	Payload []byte
	// Claims says that Payload is a claim report. The lines of a source that a local process can write are claims
	// only: they never reach a login report, so they mark no certificate used and clear no alarm.
	Claims bool
	Seq    uint64
	// State is what apply keeps once Payload is written, or at once when Payload is nil. The batch's loss goes into the
	// login report with what the state's Lost held, and into the state's Unshown.
	State LoginState
}

const sshdAccepted = `^\S+ (?:sshd|sshd-session)(?:\[\d+\])?: Accepted publickey for `

// certLogin is what sshd logs for every certificate login at its default log level. It is anchored on both ends, so a line that holds the words in another
// place, such as in a user name, is none.
var certLogin = regexp.MustCompile(sshdAccepted + `(\S+) from (\S+) port (\d+) ssh2: \S+-CERT (SHA256:\S+) ID (.*) \(serial (\d+)\) CA \S+ (SHA256:\S+)$`)

// certAccepted is any line of sshd's that starts a certificate login. A line that it matches and certLogin does not is
// a login that no report would show, so it counts as lost.
var certAccepted = regexp.MustCompile(sshdAccepted + `.*-CERT`)

// BuildLogins builds a login report for lines that prove, and otherwise a claim report, each numbered in its own
// sequence. The state's cursor is the end of the lines, and no line's own time is read for it, since a sender can choose
// that time.
func BuildLogins(host string, st LoginState, ls Lines, ts uint64) (Built, error) {
	if !bundle.ValidServer(host) {
		return Built{}, fmt.Errorf("report: %q is not a host name", host)
	}
	loss := ls.skipped
	var found []hostreport.Login
	for _, l := range ls.Lines {
		m := certLogin.FindStringSubmatch(l.Text)
		if m == nil {
			if certAccepted.MatchString(l.Text) {
				loss++
			}
			continue
		}
		login, ok := loginOf(host, l.At, m)
		if !ok {
			loss++
			continue
		}
		found = append(found, login)
	}
	b := Built{State: st}
	b.State.Cursor, b.State.Lost, b.State.Unshown = ls.End, 0, st.Unshown+loss
	if !ls.proof {
		if len(found) == 0 {
			return b, nil
		}
		b.Claims = true
		b.Seq, b.State.ClaimSeq = st.ClaimSeq+1, st.ClaimSeq+1
		r := hostreport.ClaimReport{Claims: bundle.NewList(found...), Host: host, TS: ts}
		return b.withPayload(encodeChecked("claim report", &r, hostreport.DecodeClaims))
	}
	lost := st.Lost + loss
	if len(found) == 0 && lost == 0 {
		return b, nil
	}
	r := hostreport.LoginReport{Host: host, Logins: bundle.NewList(found...), Lost: lost, Seq: st.Seq + 1, TS: ts}
	// Every login report holds a login or a lost, so the one before is the one that prev_nonempty names.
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
