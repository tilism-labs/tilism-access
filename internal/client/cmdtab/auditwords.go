package cmdtab

import (
	"fmt"
	"io"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/client/audit"
)

// kindWords is the terminal's own wording of each kind of open group; the terminal and the app word the verdicts themselves.
var kindWords = map[audit.Kind]string{
	audit.KindLoginAlarm:       "a login that no logged certificate explains",
	audit.KindLoginUnverified:  "a login that Tilism Access can't confirm was issued",
	audit.KindRowAlarm:         "a certificate that was issued against the rules",
	audit.KindRowUnverifiable:  "a certificate issuance that this device can't check",
	audit.KindWithheld:         "login reports that the coordination service withheld",
	audit.KindNotCoveredRun:    "login reports that are not covered",
	audit.KindLostLogin:        "logins that the host lost before it reported them",
	audit.KindNotCoveredPeriod: "a period in which the host was not covered",
	audit.KindReusedNumbers:    "a host that reused its report numbers",
	audit.KindClock:            "the coordination service's clock and this device's disagree",
	audit.KindGap:              "a gap in the log that the service dropped",
	audit.KindRefusal:          "a log that does not extend what this device checked",
	audit.KindDropAlarm:        "certificates that this device stopped keeping for a covered host",
	audit.KindDropNotice:       "more certificates than this device keeps",
}

func hostWords(h auditHostDoc) string {
	words := h.Verdict
	if h.Why != nil {
		words += ", " + *h.Why
	}
	if h.Pending > 0 {
		words += fmt.Sprintf(", %d login reports pending", h.Pending)
	}
	if h.ClockAhead {
		words += ", and its newest report is ahead of this device's clock"
	}
	return words
}

// writeAuditWords words the same document that `--json` prints, so the 2 can't disagree. An unknown kind or tier is shown as
// it is and never as clean.
func writeAuditWords(w io.Writer, doc auditDoc) {
	say(w, "Checked at %s.\n", doc.ReadAt)
	if doc.CompletedAt == nil {
		say(w, "No check has completed on this device yet.\n")
	} else {
		say(w, "The last check that completed ended at %s.\n", *doc.CompletedAt)
	}
	if nc := doc.NotChecked; nc != nil {
		say(w, "%s\n", notCheckedWords(*nc))
	}
	if doc.Seen.OutsideTilism > 0 {
		say(w, "%d logins were under a CA that is outside Tilism Access, which is no alarm.\n", doc.Seen.OutsideTilism)
	}
	for _, h := range doc.Hosts {
		say(w, "Host %s: %s.\n", h.Host, hostWords(h))
	}
	if len(doc.Open) == 0 && doc.Overflow == nil {
		say(w, "Nothing is open.\n")
		return
	}
	say(w, "Open, until you dismiss them with tlmaccess audit dismiss ID:\n")
	for _, g := range doc.Open {
		say(w, "  %s\n", groupWords(g))
	}
	if doc.Overflow != nil {
		say(w, "  %s: %d more entries than this device lists\n", doc.Overflow.ID, doc.Overflow.Count)
	}
}

func notCheckedWords(nc auditNotChecked) string {
	since := "the start"
	if nc.Since != nil {
		since = *nc.Since
	}
	if nc.Why == notCheckedRefusal {
		return fmt.Sprintf("Issuances and logins are not checked since %s: the log does not extend what this device checked. Run tlmaccess audit restart to read it again from its recent past.", since)
	}
	return fmt.Sprintf("The last run ended early, so issuances and logins are not checked since %s.", since)
}

func groupWords(g auditGroupDoc) string {
	what, ok := kindWords[audit.Kind(g.Kind)]
	if !ok {
		what = "an entry of the kind " + g.Kind + ", which this build can't name"
	}
	var line strings.Builder
	fmt.Fprintf(&line, "%s  %s", g.ID, what)
	if g.Tier != nil {
		fmt.Fprintf(&line, " (%s)", *g.Tier)
	}
	if g.Host != nil {
		fmt.Fprintf(&line, " on %s", *g.Host)
	}
	fmt.Fprintf(&line, ", %s: %d", g.Day, g.Count)
	return line.String()
}
