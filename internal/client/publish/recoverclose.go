package publish

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

// recoveryDone is what a finished recovery reports to the owner. EachAlone means the helper signed the recovery publish each
// document on its own, so its key can't sign a later publish with a helper that keeps a baseline.
type recoveryDone struct {
	EachAlone  bool
	CutRefused []keys.RefusedCut
	Restore    []restoreItem
	Retired    *recoverAppRetired
}

// errCloseNotDone is a close asked for at a head that is not a finished recovery's. Nothing is marked, because a Done mark
// over such a head would end every later run of this recovery at a done owner that step 1 refuses.
var errCloseNotDone = errors.New("the head lacks this device's admin key or read key, or still holds a key of a lost device, so the recovery is not done and nothing was marked")

// closeRecovery is [errCloseNotDone] unless head c holds this device's keys and no key of a lost device. It writes the Done
// mark into s before it marks the owner mode done, so a run cut between the 2 writes closes again. The caller holds the mode
// and owner locks and must already have sent the recovery publish's grants documents.
func (p Publisher) closeRecovery(_ context.Context, run appRecoverRun, c appChoice, s *keys.State) (recoveryDone, error) {
	head := c.head.Doc()
	if !headHoldsRecovery(*s, run.own.Admin, head) {
		return recoveryDone{}, errCloseNotDone
	}
	published := s.Recovery != nil && s.Recovery.Publish != nil && s.Recovery.Publish.EachAlone
	eachAlone := published && run.own.Admin.Signer.Kind == signer.KindExec
	s.MarkRecoveryDone()
	if err := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, *s)); err != nil {
		return recoveryDone{}, err
	}
	if err := machine.SetState(run.paths.Mode, machine.Owner, machine.Done); err != nil {
		return recoveryDone{}, err
	}
	report := doneReportOf(run.paths.Owner, *s)
	report.EachAlone = eachAlone
	return report, nil
}

func doneReportOf(owner string, s keys.State) recoveryDone {
	return recoveryDone{CutRefused: refusedCuts(s), Retired: recoveryRetiredOf(owner, s.RetiredDir)}
}

// recoveryRetiredOf is the `retired` of the done document for dir, the directory that the recovery's swap retired. It is nil
// for no dir and once dir no longer exists, as after `tilism state remove-retired`.
func recoveryRetiredOf(owner, dir string) *recoverAppRetired {
	if dir == "" {
		return nil
	}
	since, ok := localstate.RetiredSince(owner, dir)
	if !ok {
		return nil
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return &recoverAppRetired{Dir: dir, Since: jsondoc.Time(since)}
}

// refusedCuts is each key whose cut record the coordination service refused, kept until a later answer says that the service
// stored it, and after the recovery is done until a new one starts.
func refusedCuts(s keys.State) []keys.RefusedCut {
	if s.Recovery == nil {
		return nil
	}
	return s.Recovery.CutRefused
}
