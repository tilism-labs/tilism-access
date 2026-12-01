package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

// joinCause is err with the id of the stop that it names, and it says and unwraps err as it is. The id travels in the error
// because here it depends on the step that failed, not on the kind of the error.
type joinCause struct {
	id  string
	err error
}

func (c *joinCause) Error() string { return c.err.Error() }
func (c *joinCause) Unwrap() error { return c.err }

// causedBy is err as a stop with the id id, and nil for nil. An error that no step names is [stopOther].
func causedBy(id string, err error) error {
	if err == nil {
		return nil
	}
	return &joinCause{id: id, err: err}
}

func joinStopOf(err error) string {
	var c *joinCause
	if errors.As(err, &c) {
		return c.id
	}
	return stopOther
}

// serviceStop is err, a failed call to the coordination service, as the stop `service`, the one cause that clears with no act
// of the owner's. A run whose ctx is done is [stopOther], because a cut-short run is no failure of the service.
func serviceStop(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil {
		return err
	}
	return causedBy(stopService, err)
}

// writeRecord is [join.WriteDeviceJoin] whose failure is the stop `state`.
func writeRecord(owner string, rec join.DeviceJoinRecord) error {
	return causedBy(stopState, join.WriteDeviceJoin(owner, rec))
}

// loadState is [keys.Load] whose failure is the stop `state`.
func loadState(owner string) (keys.State, error) {
	s, err := keys.Load(owner)
	return s, causedBy(stopState, err)
}

// LockedOut reports whether err is an end that exits 75 or 77: another tilism command's lock, or this device's read key
// under a passphrase that nothing here can ask for. Both promise that stdout holds nothing, so commands that print a
// document at their other exits return these ends as they are.
func LockedOut(err error) bool {
	return errors.Is(err, localstate.ErrBusy) || errors.Is(err, keys.ErrReadKeyLocked)
}

// stop is the end of a run of the device-token form with err, after the run holds this join's record. It returns err as it is,
// and for every end but a wait and a [LockedOut] end it first prints the document of the stop, whose `stop` is the id of err.
// A document that can't be printed is added to err and does not replace it.
func (s deviceJoinStart) stop(owner string, key keys.Key, rec join.DeviceJoinRecord, err error) error {
	if err == nil || errors.Is(err, machine.ErrSetupWaiting) || LockedOut(err) {
		return err
	}
	if held, found, rerr := join.ReadDeviceJoin(owner); rerr == nil && found && held.Of(s.token) {
		rec = held
	}
	doc := deviceJoinDocOf(key, rec, "", "")
	id := joinStopOf(err)
	doc.Stop = &id
	if werr := s.show(doc, nil); werr != nil {
		return fmt.Errorf("%w, and the document of the stop could not be printed: %w", err, werr)
	}
	return err
}
