package cmdtab

import (
	"fmt"
	"strconv"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/audit"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
)

// auditDocVersion is the `v` of `audit --json`. A change to a key, a type or a meaning of it is the next version.
const auditDocVersion = 1

const (
	notCheckedRefusal = "refusal"
	notCheckedEnded   = "ended"
)

// auditDoc is the document that `audit --json` prints. Every key is always present and every list is [] when empty.
type auditDoc struct {
	V           int               `json:"v"`
	ReadAt      string            `json:"read_at"`
	CompletedAt *string           `json:"completed_at"`
	NotChecked  *auditNotChecked  `json:"not_checked"`
	Seen        auditSeen         `json:"seen"`
	Hosts       []auditHostDoc    `json:"hosts"`
	Open        []auditGroupDoc   `json:"open"`
	Overflow    *auditOverflowDoc `json:"overflow"`
}

type auditNotChecked struct {
	Since *string `json:"since"`
	Why   string  `json:"why"`
}

type auditSeen struct {
	OutsideTilism uint64 `json:"outside_tilism"`
}

type auditHostDoc struct {
	Host       string  `json:"host"`
	Verdict    string  `json:"verdict"`
	Why        *string `json:"why"`
	Since      *string `json:"since"`
	ClockAhead bool    `json:"clock_ahead"`
	Pending    int     `json:"pending"`
}

type auditGroupDoc struct {
	ID      string  `json:"id"`
	Kind    string  `json:"kind"`
	Tier    *string `json:"tier"`
	Host    *string `json:"host"`
	Day     string  `json:"day"`
	Count   uint64  `json:"count"`
	Entries []any   `json:"entries"`
}

type auditOverflowDoc struct {
	ID    string `json:"id"`
	Count uint64 `json:"count"`
}

type (
	loginEntry struct {
		Account string `json:"account"`
		KeyID   string `json:"key_id"`
		At      string `json:"at"`
	}
	unverifiedLoginEntry struct {
		Account string `json:"account"`
		KeyID   string `json:"key_id"`
		At      string `json:"at"`
		Reason  string `json:"reason"`
	}
	rowEntry struct {
		KeyID  string `json:"key_id"`
		Serial string `json:"serial"`
		At     string `json:"at"`
		Reason string `json:"reason"`
	}
	runEntry struct {
		ReportKey string `json:"report_key"`
		SeqFrom   uint64 `json:"seq_from"`
		SeqTo     uint64 `json:"seq_to"`
		At        string `json:"at"`
		To        string `json:"to"`
	}
	withheldEntry struct {
		runEntry
		Late []lateEntry `json:"late"`
	}
	lateEntry struct {
		Account string  `json:"account"`
		KeyID   string  `json:"key_id"`
		At      string  `json:"at"`
		Tier    string  `json:"tier"`
		Reason  *string `json:"reason"`
	}
	spanEntry struct {
		At string `json:"at"`
		To string `json:"to"`
	}
	atEntry struct {
		At string `json:"at"`
	}
	refusalEntry struct {
		At    string  `json:"at"`
		Since *string `json:"since"`
	}
)

// entryShapes is the 1 table of what an entry of each kind shows, so the document has no branch on a kind. A kind that is in
// neither it nor audit.Kind.Tier is an error, never a group of no shape.
var entryShapes = map[audit.Kind]func(audit.Entry) any{
	audit.KindLoginAlarm: func(e audit.Entry) any {
		return loginEntry{Account: quoted(e.Account), KeyID: quoted(e.KeyID), At: stamp(e.At)}
	},
	audit.KindLoginUnverified: func(e audit.Entry) any {
		return unverifiedLoginEntry{Account: quoted(e.Account), KeyID: quoted(e.KeyID), At: stamp(e.At), Reason: e.Reason}
	},
	audit.KindRowAlarm:        rowShape,
	audit.KindRowUnverifiable: rowShape,
	audit.KindWithheld: func(e audit.Entry) any {
		return withheldEntry{runEntry: runShape(e), Late: lateShapes(e.Late)}
	},
	audit.KindNotCoveredRun:    func(e audit.Entry) any { return runShape(e) },
	audit.KindLostLogin:        func(e audit.Entry) any { return runShape(e) },
	audit.KindNotCoveredPeriod: spanShape,
	audit.KindGap:              spanShape,
	audit.KindReusedNumbers:    atShape,
	audit.KindClock:            atShape,
	audit.KindDropAlarm:        atShape,
	audit.KindDropNotice:       atShape,
	audit.KindRefusal: func(e audit.Entry) any {
		return refusalEntry{At: stamp(e.At), Since: optionalStamp(e.Since)}
	},
}

func rowShape(e audit.Entry) any {
	return rowEntry{KeyID: quoted(e.KeyID), Serial: strconv.FormatUint(e.Serial, 10), At: stamp(e.At), Reason: e.Reason}
}

// lateShapes is the `late` of a withheld run, [] when no listed report has arrived since. A late login with no reason is
// an alarm, and one with a reason is an unverified login.
func lateShapes(late []audit.LateLogin) []lateEntry {
	out := make([]lateEntry, 0, len(late))
	for _, l := range late {
		kind, reason := audit.KindLoginAlarm, (*string)(nil)
		if l.Reason != "" {
			kind, reason = audit.KindLoginUnverified, new(string(audit.KindLoginUnverified))
		}
		tier, _ := kind.Tier()
		out = append(out, lateEntry{Account: quoted(l.Account), KeyID: quoted(l.KeyID), At: stamp(l.At), Tier: tier, Reason: reason})
	}
	return out
}

func runShape(e audit.Entry) runEntry {
	return runEntry{ReportKey: e.ReportKey, SeqFrom: e.SeqFrom, SeqTo: e.SeqTo, At: stamp(e.At), To: stamp(e.To)}
}

func spanShape(e audit.Entry) any { return spanEntry{At: stamp(e.At), To: stamp(e.To)} }
func atShape(e audit.Entry) any   { return atEntry{At: stamp(e.At)} }

func quoted(s string) string { return strconv.Quote(s) }

func optionalQuoted(s string) *string {
	if s == "" {
		return nil
	}
	return orNull(quoted(s))
}

// stamp renders a time in microseconds as RFC 3339 in UTC, cut to the second.
func stamp(micros uint64) string {
	return jsondoc.Time(time.UnixMicro(int64(micros))) //nolint:gosec // G115: the state's decode holds every time to 2^53-1
}

func optionalStamp(micros uint64) *string {
	if micros == 0 {
		return nil
	}
	s := stamp(micros)
	return &s
}

type auditRead struct {
	State audit.State
	// Result's Hosts are empty for a run that ended before its coverage or refused.
	Result audit.Result
	// Ended is nil for a run that completed or refused; a refusal is no early end.
	Ended error
	Now   time.Time
}

// newAuditDoc refuses a group of a kind that has no shape, which the state's own checks never let in.
func newAuditDoc(r auditRead) (auditDoc, error) {
	s, now := r.State, uint64(r.Now.UnixMicro())
	doc := auditDoc{
		V: auditDocVersion, ReadAt: jsondoc.Time(r.Now), CompletedAt: optionalStamp(s.LastRun),
		NotChecked: notChecked(r), Seen: auditSeen{OutsideTilism: uint64(r.Result.Outside)}, //nolint:gosec // G115: a count of logins, never negative
		Hosts: auditHosts(r, now), Open: []auditGroupDoc{},
	}
	for _, g := range s.Open.Groups {
		shape, ok := entryShapes[g.Kind]
		if !ok {
			return auditDoc{}, fmt.Errorf("the audit state holds a group of the kind %q, which this build does not show", g.Kind)
		}
		tier, _ := g.Kind.Tier()
		group := auditGroupDoc{
			ID: g.ID(), Kind: string(g.Kind), Tier: orNull(tier), Host: optionalQuoted(g.Host), Day: g.Day, Count: g.Count,
			Entries: make([]any, 0, len(g.Entries)),
		}
		for _, e := range g.Entries {
			group.Entries = append(group.Entries, shape(e))
		}
		doc.Open = append(doc.Open, group)
	}
	if s.Open.Overflow > 0 {
		doc.Overflow = &auditOverflowDoc{ID: audit.OverflowID(), Count: s.Open.Overflow}
	}
	return doc, nil
}

// notChecked is `not_checked`: a standing refusal wins over an early end, and a run that completed with no refusal standing
// has none.
func notChecked(r auditRead) *auditNotChecked {
	switch {
	case r.State.RefusalStands:
		var since uint64
		if r.State.Held != nil {
			since = r.State.Held.TS
		}
		return &auditNotChecked{Since: optionalStamp(since), Why: notCheckedRefusal}
	case r.Ended != nil:
		return &auditNotChecked{Since: optionalStamp(r.State.LastRun), Why: notCheckedEnded}
	}
	return nil
}

// auditHosts is `hosts`: what the run found of each host when it completed its coverage, and what the device holds
// otherwise.
func auditHosts(r auditRead, now uint64) []auditHostDoc {
	found := r.Result.Hosts
	if r.Ended != nil || r.Result.Outcome == audit.Refused || r.Result.Outcome == audit.Empty {
		found = r.State.HeldHostResults(now)
	}
	out := make([]auditHostDoc, 0, len(found))
	for _, h := range found {
		doc := auditHostDoc{
			Host: quoted(h.Name), Verdict: standingWord(h.Verdict.Standing), Why: orNull(string(h.Verdict.Why)),
			Since: optionalStamp(h.Verdict.Since), ClockAhead: h.ClockAhead, Pending: h.Pending,
		}
		out = append(out, doc)
	}
	return out
}

func standingWord(s audit.Standing) string {
	switch s {
	case audit.Covered:
		return "covered"
	case audit.NotCheckable:
		return "not-checkable"
	case audit.NotCovered:
		return "not-covered"
	}
	return "unknown"
}
