package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tlmaccess/internal/host/rootowned"
)

// rolledBackName marks a host that `tlmaccess-apply rollback` took out of tlmaccess's hands, and the file being there is
// the mark, whatever its bytes. It holds rolledBackDone or rolledBackTaken once sshd has reloaded without tlmaccess's
// drop-in, and anything else while the rollback is pending.
const rolledBackName = "rolled-back.json"

var (
	rolledBackDone = []byte("{}")
	// rolledBackTaken marks a done rollback whose accounts a run has taken back. No later run does it again, so a
	// sudoers drop-in that the owner puts back by hand on the rolled-back host stays.
	rolledBackTaken   = []byte(`{"access_taken":true}`)
	rolledBackPending = pendingMark("")
)

// pendingBody is what the mark holds while the rollback is pending: foreign is the path of a file that tlmaccess did not
// write, at the drop-in path, and "" for any other cause.
type pendingBody struct {
	Pending bool   `json:"pending"`
	Foreign string `json:"foreign,omitempty"`
}

func pendingMark(foreign string) []byte {
	b, _ := json.Marshal(pendingBody{true, foreign})
	return b
}

// RollBack durably marks the host as rolled back before anything of the rollback is undone, so the mark is the commit
// point that every later run finishes from. The mark says the rollback is pending until SetRollBackDone, and it forgets
// that the accounts were taken back, so that they are taken back again. Only an enrol of a host that has applied nothing
// and has nothing staged removes it (EndRollBack).
func (s *Store) RollBack(ctx context.Context) error {
	return s.put(ctx, rolledBackName, rolledBackPending, nil)
}

// RolledBack is whether the host is marked as rolled back. A path that someone other than root can replace is damage,
// and a file whatever its bytes is the mark, so a damaged mark never reads as a host that applies.
func (s *Store) RolledBack(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("state: %w", err)
	}
	if why := rootowned.Problem(filepath.Join(s.dir, rolledBackName)); why != "" {
		return false, damaged(rolledBackName, errors.New(why))
	}
	return s.exists(rolledBackName)
}

// RollBackPending is whether the host is rolled back and sshd may still serve tlmaccess's drop-in. A mark whose bytes are
// not the ones SetRollBackDone writes is pending, so that damage never reads as a rollback that landed.
func (s *Store) RollBackPending(ctx context.Context) (bool, error) {
	b, ok, err := s.load(ctx, rolledBackName)
	return ok && !bytes.Equal(b, rolledBackDone) && !bytes.Equal(b, rolledBackTaken), err
}

// RollBackAccessTaken is whether the mark is that of a done rollback whose accounts a run has taken back. Any other mark,
// a damaged one included, says not, so that damage costs a takeaway again and never leaves a drop-in of apply's.
func (s *Store) RollBackAccessTaken(ctx context.Context) (bool, error) {
	b, _, err := s.load(ctx, rolledBackName)
	return err == nil && bytes.Equal(b, rolledBackTaken), err
}

// SetRollBackDone records that sshd has reloaded without tlmaccess's drop-in on a host marked as rolled back, and whether the
// run has taken back the accounts. A mark that says so already is not written again, since every run of a rolled-back host
// calls it.
func (s *Store) SetRollBackDone(ctx context.Context, accessTaken bool) error {
	want := rolledBackDone
	if accessTaken {
		want = rolledBackTaken
	}
	b, ok, err := s.load(ctx, rolledBackName)
	if err != nil || !ok || bytes.Equal(b, want) {
		return err
	}
	return s.put(ctx, rolledBackName, want, nil)
}

// SetRollBackPending records that sshd may still serve tlmaccess's drop-in on a host marked as rolled back, so that a mark that said done goes back to pending and forgets that the
// accounts were taken back. foreign is the path of a file that tlmaccess did not write which holds it, and "" for any other cause.
func (s *Store) SetRollBackPending(ctx context.Context, foreign string) error {
	b, ok, err := s.load(ctx, rolledBackName)
	if err != nil || !ok || bytes.Equal(b, pendingMark(foreign)) {
		return err
	}
	return s.put(ctx, rolledBackName, pendingMark(foreign), nil)
}

// RollBackForeign is the path of the file that holds a pending rollback, and "" when no file does or the mark does not
// say so.
func (s *Store) RollBackForeign(ctx context.Context) (string, error) {
	b, _, err := s.load(ctx, rolledBackName)
	var body pendingBody
	if err != nil || json.Unmarshal(b, &body) != nil {
		return "", err
	}
	return body.Foreign, nil
}

// EndRollBack removes the mark as the last write of an enrol, so that a crash before it leaves the host rolled back and
// the next enrol finishes it.
func (s *Store) EndRollBack(ctx context.Context) error { return s.remove(ctx, rolledBackName) }
