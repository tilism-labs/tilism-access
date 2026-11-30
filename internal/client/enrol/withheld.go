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
