package enrol

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Verdict is what a verified report says of a grants document that a device sent a host. The zero value is [NotYet], so
// that a verdict that nothing set never says applied.
type Verdict int

const (
	// NotYet is a report that does not name the document: the host runs another one, or none, or the document was never
	// known.
	NotYet Verdict = iota
	// Applied is a report that names the document, from a pin that vouches for the host's key.
	Applied
	// Refused is a report whose rejected document is the one that was sent.
	Refused
	// NotConfirmed is a report that names the document, from a pin that nothing but the owner's own answer vouched for, or
	// from no pin at all. A first-use answer never confirms.
	NotConfirmed
)

// Judge is the 1 judgement of whether a verified report shows that the host applied the grants document of hash sent. A
// rejection of sent is [Refused] and is read before the hash, so a host that names a document as both run and refused is never
// applied, and a match is [Applied] only when pin vouches for the key, otherwise [NotConfirmed].
func Judge(report hostreport.AppliedReport, sent string, pin hosts.Pin) (v Verdict, doubt string) {
	switch {
	case sent == "":
		return NotYet, ""
	case report.Rejected.Hash == sent:
		return Refused, ""
	case report.Hash != sent:
		return NotYet, ""
	case pin == "":
		return NotConfirmed, fmt.Sprintf("this device holds no record of %s, so nothing here confirms its key, and it does not count as applied. Run tilism host add %s on this device", report.Host, report.Host)
	case !pin.Vouches():
		return NotConfirmed, fmt.Sprintf("the pin is %s, so nothing confirms its key, and it does not count as applied. Check it on the server with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", pin)
	}
	return Applied, ""
}

// Findings is what a verified report says besides what [Judge] decides: looks are what needs a look, and info is the notices
// of the exact kind [hostreport.KindNetworkDenialResidual], which a client shows and does not count. A notice of any other
// kind, an unknown one included, is a look.
func Findings(report hostreport.AppliedReport) (looks, info []string) {
	l, i := FindingSet(report)
	return lines(l), lines(i)
}

// Finding is 1 finding of [FindingSet], as `status --json` prints it and as [Finding.Line] says it. A notice's Subject and
// Text are the host's words, quoted and clipped by [canon.Quote] once, here, so that no reader escapes them again.
type Finding struct {
	Kind    string
	Subject string
	Text    string
	line    string
}

// Line is the sentence that `status` and `host push` print for f.
func (f Finding) Line() string { return f.line }

func FindingSet(report hostreport.AppliedReport) (looks, info []Finding) {
	if revert, reverted := Reverted(report); reverted {
		text := fmt.Sprintf("refused or undid version %d: %s", revert.Undone.Version, canon.Quote([]byte(revert.Undone.Text)))
		looks = append(looks, Finding{Text: text, line: text})
	}
	for _, r := range report.Refused.All() {
		f := notice(r)
		if r.Kind == hostreport.KindNetworkDenialResidual {
			info = append(info, f)
		} else {
			looks = append(looks, f)
		}
	}
	if report.Expired {
		looks = append(looks, own("its grants document expired, so it dropped the routine and delegated CA lines"))
	}
	if report.RoutineDropped {
		looks = append(looks, own("it dropped the routine CA line, because it has had no verified sync for routine_sync_hours"))
	}
	return looks, info
}

func own(text string) Finding { return Finding{Text: text, line: text} }

func notice(r hostreport.Refusal) Finding {
	f := Finding{Kind: r.Kind, Text: canon.Quote([]byte(r.Text))}
	line := "notice"
	if r.Kind != "" {
		line += " " + canon.Quote([]byte(r.Kind))
	}
	if r.Subject != "" {
		f.Subject = canon.Quote([]byte(r.Subject))
		line += " " + f.Subject
	}
	f.line = line + ": " + f.Text
	return f
}

func lines(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.line)
	}
	return out
}

// InfoLine is the indented line that shows 1 piece of info of [Findings] under the line of the server called name, the 1
// wording that `status` and `host push` both print.
func InfoLine(name, info string) string { return "  " + name + ": for information, " + info }
