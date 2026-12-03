package push

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/host/spool/pushanswer"
)

// maxShownRefusals caps the refused texts shown after a line, because a host that is not what it says it is can write 16 in
// each of 32 answers. The rest are counted.
const maxShownRefusals = 8

// hostReport is what became of 1 server in a run. Only confirmation, made from the host's signed applied-state report, says
// that the host applied anything, because the answer says nothing of what the host runs.
type hostReport struct {
	name    string
	skipped string
	loadErr error
	unsent  []held.Skipped
	failure error
	// sentOn is whether the failed session had started to send its push, so the host may have taken it whatever the
	// failure says. It is false only for a failure before any ssh ran.
	sentOn bool

	pushes          int
	grantsSent      int
	recordsSent     int
	grants, records pushanswer.Tally
	unreadLines     uint64
	dangers         uint64
	refused         []string

	// confirmation is set only for a server that was sent something and did not fail ([hostReport.sentSomething]). Its zero
	// value is a server that is not confirmed.
	confirmation confirmation
}

func (r hostReport) sentSomething() bool { return r.failure == nil && r.pushes > 0 }

// confirmed is whether a signed report said that the server applied with nothing needing a look, and no answer said that something did not
// land. The answer never makes a host count as applied; it can only make a confirmed host need a look.
func (r hostReport) confirmed() bool {
	return r.confirmation.applied && len(r.confirmation.looks) == 0 &&
		r.grants.Landed() && r.records.Landed() && r.unreadLines == 0 && r.dangers == 0
}

func (r *hostReport) heard(push onePush, a pushanswer.Answer) {
	r.pushes++
	r.grantsSent += push.grants
	r.recordsSent += push.records
	r.grants, r.records = sum(r.grants, a.Grants), sum(r.records, a.Records)
	r.unreadLines += a.Unread
	r.dangers += a.Dangers
	r.refused = append(r.refused, a.Refused...)
}

func sum(a, b pushanswer.Tally) pushanswer.Tally {
	return pushanswer.Tally{Accepted: a.Accepted + b.Accepted, Deferred: a.Deferred + b.Deferred, Failed: a.Failed + b.Failed,
		Refused: a.Refused + b.Refused, Replay: a.Replay + b.Replay, Stale: a.Stale + b.Stale}
}

// needsLook is whether the owner has more to do for this server than read the line. Only a server that holds nothing, or that
// applied what it was sent, is clear.
func (r hostReport) needsLook() bool {
	return r.skipped != "" || r.loadErr != nil || r.failure != nil || len(r.unsent) > 0 || r.pushes > 0 && !r.confirmed()
}

// print writes the server's line and the lines under it. The files and the host's words are quoted and clipped because they
// come from the owner's disk and from the host.
func (r hostReport) print(w io.Writer) {
	switch {
	case r.skipped != "":
		say(w, "%s: not reached: %s\n", r.name, r.skipped)
	case r.loadErr != nil:
		say(w, "%s: nothing was sent, because what this device holds for it can't be read: %v\n", r.name, r.loadErr)
	case r.failure != nil && !r.sentOn && r.pushes == 0:
		say(w, "%s: nothing was sent: %v\n", r.name, r.failure)
	case r.failure != nil && !r.sentOn:
		say(w, "%s: stopped after the host answered %s (%s), and nothing more was sent: %v\n", r.name, count(r.pushes, "push"), r.sentWords(), r.failure)
	case r.failure != nil && r.pushes == 0:
		say(w, "%s: failed, and the host may have taken the push that was sent: %v. Run tilism status %s to read what it runs.\n",
			r.name, r.failure, r.name)
	case r.failure != nil:
		say(w, "%s: failed after the host answered %s (%s), and it may have taken the push that was sent next: %v. Run tilism status %s to read what it runs.\n",
			r.name, count(r.pushes, "push"), r.sentWords(), r.failure, r.name)
	case r.pushes == 0 && len(r.unsent) > 0:
		say(w, "%s: nothing was sent, because every file held for it was skipped (the reasons are below)\n", r.name)
	case r.pushes == 0:
		say(w, "%s: nothing is held for it\n", r.name)
	default:
		say(w, "%s: %s\n  sent %s. The host's answer says %s.\n", r.name, r.confirmation.words(), r.sentWords(), r.says())
	}
	for _, f := range r.unsent {
		say(w, "  not sent: %s: %v\n", canon.Quote([]byte(f.File)), f.Why)
	}
	sayQuoted(w, "the host refused with", r.refused)
	sayQuoted(w, "the host's status says", r.confirmation.notes)
	for _, look := range r.confirmation.looks {
		say(w, "  its report needs a look: %s\n", look)
	}
	for _, info := range r.confirmation.info {
		say(w, "%s\n", enrol.InfoLine(r.name, info))
	}
}

func sayQuoted(w io.Writer, lead string, texts []string) {
	for i, text := range texts {
		if i == maxShownRefusals {
			say(w, "  and %d more that are not shown\n", len(texts)-maxShownRefusals)
			return
		}
		say(w, "  %s %s\n", lead, canon.Quote([]byte(text)))
	}
}

func (r hostReport) sentWords() string {
	return countRuleSets(r.grantsSent) + " and " + count(r.recordsSent, "record")
}

func (r hostReport) says() string {
	parts := []string{"grants " + tallyWords(r.grants), "records " + tallyWords(r.records)}
	if r.unreadLines > 0 {
		parts = append(parts, count(int(r.unreadLines), "line")+" unread") //nolint:gosec // G115: at most 16 for each of at most 32 answers
	}
	if r.dangers > 0 {
		parts = append(parts, strconv.FormatUint(r.dangers, 10)+" danger lines")
	}
	return strings.Join(parts, "; ")
}

func tallyWords(t pushanswer.Tally) string {
	var parts []string
	for _, o := range []struct {
		n    uint64
		what string
	}{{t.Accepted, "accepted"}, {t.Deferred, "deferred"}, {t.Failed, "failed"}, {t.Refused, "refused"}, {t.Replay, "replay"}, {t.Stale, "stale"}} {
		if o.n > 0 {
			parts = append(parts, strconv.FormatUint(o.n, 10)+" "+o.what)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func countRuleSets(n int) string {
	if n == 1 {
		return "1 set of access rules"
	}
	return strconv.Itoa(n) + " sets of access rules"
}

func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
