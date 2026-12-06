package publish

import "github.com/tilism-labs/tilism-access/internal/signer"

// The ids of `stop` that `ca host --json` and `ca managed --json` print, besides [stopConfirmMove], [stopDeclined] and
// [stopOther], which every move form shares.
const (
	stopBlockingGrants   = "blocking-grants"
	stopHostedRefused    = "hosted-refused"
	stopHostedUnanswered = "hosted-unanswered"
	stopNotHosted        = "not-hosted"
	stopOldReport        = "old-report"
	stopCAPairFirst      = "pair-first"
	stopOtherChanges     = "other-changes"
)

// caMoveStops holds every stop id of a routine CA move's app form but `other`. [ErrCAUnchanged] is no row because it is no
// stop: the document says `unchanged` as its end.
var caMoveStops = stopTable{
	{ErrCAConfirm, stopConfirmMove},
	{ErrCAManagedGrants, stopBlockingGrants},
	{ErrCAHostedRefused, stopHostedRefused},
	{ErrCABindUnanswered, stopHostedUnanswered},
	{ErrCANotHosted, stopNotHosted},
	{ErrOldReport, stopOldReport},
	{ErrCAPairFirst, stopCAPairFirst},
	{ErrCAMoveDiffers, stopOtherChanges},
	{signer.ErrDeclined, stopDeclined},
}

// CAMoveStopID is the id of the stop that err ends a routine CA move with in the app's form, and [stopOther] for an end that no
// row of [caMoveStops] names.
func CAMoveStopID(err error) string { return caMoveStops.of(err) }
