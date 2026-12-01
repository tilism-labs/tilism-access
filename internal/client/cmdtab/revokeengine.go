package cmdtab

import (
	"context"
	"errors"
	"io"
)

// removalPhase is the first phase of `key revoke --json` that holds. The phases are read from the removal's record, the
// recorded choice and the verified chain, and none is stored.
type removalPhase int

const (
	phaseNone removalPhase = iota
	phaseChosen
	phaseLetGo
	phaseSigned
	phaseLanded
)

// holdsRecord is whether the removal's record is held, which is the 3 phases from phaseLetGo on.
func (p removalPhase) holdsRecord() bool { return p >= phaseLetGo }

type removalChoice struct {
	Label     string
	Keep      []string
	DropCarry bool
}

type removalRun struct {
	removalChoice
	ConfirmDrops string
}

// removalView holds the phase and its choice. Choice is the held record's choice in the 3 phases that hold the record, the
// state's recorded choice in the chosen phase, and zero in the none phase.
type removalView struct {
	Phase  removalPhase
	Choice removalChoice
}

// removalEngine has 1 method for each step of the `key revoke --json` removal, so the form holds the order of the steps and the
// engine holds what each one reads, decides, builds, signs and writes. Every step that stops returns a [removalStop] for its
// id, and any other error is the stop `other`.
type removalEngine interface {
	// Begin takes the owner lock and reads the state, and returns the session that holds the lock until its Close.
	Begin(ctx context.Context) (removalSession, error)
}

// removalSession is the removal under 1 owner lock. A step that stops returns the facts that its document prints, such as
// `posted_to`, with the stop as its error.
type removalSession interface {
	io.Closer
	// Held is whether this device holds the removal's record, read from the state alone, so that a run that ends at any step
	// says `started` whatever that step was.
	Held() bool
	// Follow follows the head as `tilism publish` does. A head that lacks this device's admin key is the `new-key` stop.
	Follow(ctx context.Context) error
	// Phase reads the view and writes nothing. It ends the run at the stops that the state decides before any step: the held
	// removal of another LABEL than run's, and an earlier change that waits while no removal is held.
	Phase(ctx context.Context, run removalRun) (removalView, error)
	// LetGo drops any pair of the removal, then in 1 write the record and the drops, and keeps the choice, so a stop between
	// the 2 writes is that phase again.
	LetGo(ctx context.Context) error
	Land(ctx context.Context) (removalDoc, error)
	// Resend never stops at a head whose admin_threshold is above 1, because the pair that it sends is signed already.
	Resend(ctx context.Context) (removalDoc, error)
	// Choose stops at a head whose admin_threshold is above 1, builds the removal up to the `drops` wait and, with the
	// owner's yes, signs and sends it. A run with no LABEL ends at the `lost-device` wait.
	Choose(ctx context.Context, run removalRun) (removalDoc, error)
}

// errRemovalNotBuilt is the end of every run until the removal's engine is built, which exits 1 as the stop `other`.
var errRemovalNotBuilt = errors.New("removing a device with key revoke --json is not built in this tilism yet. Run tilism key revoke LABEL on a device that has a terminal")

// unbuiltRemoval ends every run at [errRemovalNotBuilt] before it touches the state.
type unbuiltRemoval struct{}

func (unbuiltRemoval) Begin(context.Context) (removalSession, error) { return nil, errRemovalNotBuilt }

func (c *Call) removal() removalEngine { return unbuiltRemoval{} }
