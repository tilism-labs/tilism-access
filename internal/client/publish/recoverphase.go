package publish

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// recoveryPhase is where a run of the app's recovery finds the recovery. Nothing stores it, because only the chain says
// what the coordinator took and a stored phase could disagree with it after a timeout.
type recoveryPhase int

const (
	phaseChoose recoveryPhase = iota
	phaseChosen
	phaseDropsBuilt
	phaseDropsSigned
	phaseDropsLanded
	phaseRecoverySigned
	phaseRecoveryLanded
	phaseDone
)

// recoveryView's heldKnown is false only when the signer keeps no baseline ([signer.ErrFollowUnsupported]), and held then says
// nothing. `policy none` is a known answer, so a helper that forgot its baseline is not one that keeps none.
type recoveryView struct {
	head      policydoc.Parsed
	chain     *signer.ChainLinks
	held      signer.Held
	heldKnown bool
}

// onChain reports whether the chain that the run followed holds the document at version with hash. The head is compared
// without a read, and a version above it is not on the chain.
func (v recoveryView) onChain(ctx context.Context, version uint64, hash string) (bool, error) {
	switch head := v.head.Doc().Version; {
	case version > head:
		return false, nil
	case version == head:
		return v.head.Hash() == hash, nil
	}
	got, err := v.chain.Hash(ctx, version)
	if err != nil {
		return false, err
	}
	return got == hash, nil
}

// followMatched reports whether the signer's baseline is the head or the signer keeps no baseline. It asks heldKnown and not
// [signer.Held.None], which is also true of `policy none`, where a helper that forgot its baseline still needs the recovery
// publish to renew the head.
func (v recoveryView) followMatched() bool {
	h := v.held
	return !v.heldKnown || (!h.Anchor && !h.Recovery && h.Version == v.head.Doc().Version && h.Hash == v.head.Hash())
}

// phaseOf is the first phase that holds, from [phaseDone] down. Every phase past [phaseChoose] needs the choice, none
// included, and a head that names no candidate holds the choice of none without a record. It fails when the chain can't say
// whether a recorded publish is on it.
func phaseOf(ctx context.Context, s keys.State, own keys.Key, backup string, at recoveryView) (recoveryPhase, error) {
	head := at.head.Doc()
	if headHoldsRecovery(s, own, head) {
		switch {
		case s.Recovery != nil && s.Recovery.Done:
			return phaseDone, nil
		case at.followMatched():
			return phaseRecoveryLanded, nil
		}
	}
	if s.Recovery != nil && s.Recovery.Publish != nil {
		published := s.Recovery.Publish
		landed, err := at.onChain(ctx, published.Version, published.Hash)
		if err != nil {
			return phaseChoose, err
		}
		if !landed {
			return phaseRecoverySigned, nil
		}
	}
	var drops *keys.RecordedDrops
	if s.Recovery != nil {
		drops = s.Recovery.Drops
	}
	switch {
	case !s.ChoiceRecorded() && len(lostCandidates(head, backup, s.ReadKey)) > 0:
		return phaseChoose, nil
	case !holdsLostKey(head, s):
		return phaseDropsLanded, nil
	case drops == nil:
		return phaseChosen, nil
	case !drops.Signed:
		return phaseDropsBuilt, nil
	}
	return phaseDropsSigned, nil
}

type dropsAnswer int

const (
	// dropsYes signs the drops.
	dropsYes dropsAnswer = iota //nolint:unused // the yes of the drops step, which no front end gives yet
	// dropsWait is the app's no: it keeps the choice of lost devices and ends the run at the wait.
	dropsWait
	// dropsChooseAgain is the terminal's no: it clears the choice and asks again.
	dropsChooseAgain //nolint:unused // the terminal's no, which no front end gives yet
)

type recoveryFront interface {
	methodChooser
	confirmDrops(ctx context.Context, wait recoverAppDrops) (dropsAnswer, error)
	device() deviceSigner
	done(report recoveryDone) error
}
