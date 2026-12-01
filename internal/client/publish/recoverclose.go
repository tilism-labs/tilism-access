package publish

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// recoveryDone is what a finished recovery reports to the owner. EachAlone means the helper signed the recovery publish each
// document on its own, so its key can't sign a later publish with a helper that keeps a baseline.
type recoveryDone struct {
	EachAlone  bool
	CutRefused []keys.RefusedCut
	Restore    []restoreItem
}

func (p Publisher) closeRecovery(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State) (recoveryDone, error) {
	return recoveryDone{}, errAppRecoverNotBuilt
}
