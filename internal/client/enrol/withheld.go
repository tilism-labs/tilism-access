package enrol

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Refusing is whether report names a refused document in `rejected` beside a document that the host applied, the 1 kind of
// report whose applied document may still give what the owner removed since. Only such a report is read for [Withheld].
func Refusing(report hostreport.AppliedReport) bool {
	return report.Rejected.Hash != "" && report.Hash != ""
}

// Withheld is the findings of a [Refusing] host for removed, which is what its applied document gives and the owner's later
// document does not. No finding offers a command, because `agent revoke` and `key revoke` revoke only what the published head
// still lists.
func Withheld(report hostreport.AppliedReport, removed []policy.Removal) []Finding {
	if len(removed) == 0 {
		return nil
	}
	out := []Finding{own(stillRuns(report) + ", which still gives what you removed, listed below. " + fixAndPublish)}
	for _, r := range removed {
		out = append(out, own(withheldLine(r)))
	}
	return out
}

// fixAndPublish ends the first finding of [Withheld] and [WithheldUnknown], because the host defers every later document until
// the cause of the refusal is fixed.
const fixAndPublish = "Fix the cause and publish again"

// WithheldUnknown is the 1 finding of a [Refusing] host when what its applied document still gives can't be told, and why
// says why in this device's words. A cause that is not nil follows why, quoted and clipped, because the coordination
// service's words can be in it.
func WithheldUnknown(report hostreport.AppliedReport, why string, cause error) Finding {
	line := stillRuns(report) + ", and what it still gives that you removed can't be shown, because " + why
	if cause != nil {
		line += ": " + canon.Quote([]byte(cause.Error()))
	}
	return own(line + ". " + fixAndPublish)
}

// RecordWithheld is the finding of a host whose records the coordination service lists without the record id, which this device
// has seen and no mark of the host has spent. The caller holds id to the record ID grammar, since it is the only word of the
// service in the sentence.
func RecordWithheld(id string) Finding {
	return own("the coordination service withholds the record " + id + " from it, which this device has seen listed or posted and no mark has spent")
}

// ListsPastRoom is the finding of a host whose records the coordination service lists past its safety net room for role,
// which an honest list never does. role is this device's own word for the pool, never the service's.
func ListsPastRoom(role string) Finding {
	return own("the coordination service lists more " + role + " records for it than it may hold")
}

// StayedBehind is the finding of a host whose digest has not matched the records that this device has seen for span, such as
// "7m". It is no finding of misconduct, because an honest burst of records gives it too.
func StayedBehind(span string) Finding {
	return own("it has stayed behind the records that you have seen for " + span + ". A burst of new records can cause this, so it does not show that the coordination service withholds one")
}

// NotCaughtUp is the information of a host whose digest has not matched the records that this device has seen for less than 405
// seconds, which a sync round or 2 explains.
func NotCaughtUp() Finding {
	return own("it has not caught up with the records that you have seen yet")
}

// RecordsCantRun is the information of a host whose records this device could not check, and why. It is never a finding of
// its own, because a list or a report that could not be read says nothing of what was withheld.
func RecordsCantRun(why string) Finding { return own("its records can't be checked, because " + why) }

func stillRuns(report hostreport.AppliedReport) string {
	if _, reverted := Reverted(report); reverted {
		return fmt.Sprintf("still runs version %d", report.Version)
	}
	return fmt.Sprintf("refused version %d with %s and still runs version %d", report.Rejected.Version, canon.Quote([]byte(report.Rejected.Text)), report.Version)
}

// withheldLine is the 1 sentence for a removal that a host still gives. An admin or emergency key says that no revocation
// takes it away.
func withheldLine(r policy.Removal) string {
	line := "still gives what you removed: " + r.Words
	if r.Unrevocable {
		line += ". No revocation takes it away there, because a host skips the revocation of a key that the document it runs lists as an admin or emergency key"
	}
	return line
}
