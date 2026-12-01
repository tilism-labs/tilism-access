package keys

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	RestoreServers    = "servers"
	RestoreDevices    = "devices"
	RestoreAgents     = "agents"
	RestoreCA         = "ca"
	RestoreBreakGlass = "break-glass"
	RestoreReview     = "review"
)

// maxChecklistItems is the most items that the checklist names of 1 policy: 1 for each name that the decoder lets a policy hold
// (4096 servers, 16 admin keys, 256 agents and 64 delegations), and 1 for each of the 3 items that have none. It bounds
// [State.Dismissed] and [RemovalWalk.Items].
const maxChecklistItems = 4096 + 16 + 256 + 64 + 3

var ErrRestoreItem = errors.New("that is no item of the checklist of what a removal took away")

// RestoreItemNamed reports whether the items of id have a name: those of a server, a device and an agent do, while the CA, the
// break-glass key and the review are 1 each.
func RestoreItemNamed(id string) bool {
	return slices.Contains([]string{RestoreServers, RestoreDevices, RestoreAgents}, id)
}

// CheckRestoreItem holds id and name to the forms that `status --json` prints and `tilism restore dismiss` takes; name is ""
// for an item with no name. The error wraps [ErrRestoreItem].
func CheckRestoreItem(id, name string) error {
	switch {
	case !slices.Contains([]string{RestoreServers, RestoreDevices, RestoreAgents, RestoreCA, RestoreBreakGlass, RestoreReview}, id):
		return fmt.Errorf("%q is no id of the checklist, which has servers, devices, agents, ca, break-glass and review: %w", id, ErrRestoreItem)
	case !RestoreItemNamed(id) && name != "":
		return fmt.Errorf("the item %s has no name, so %q names none: %w", id, name, ErrRestoreItem)
	case RestoreItemNamed(id) && name == "":
		return fmt.Errorf("the item %s names 1 thing, and no name was given: %w", id, ErrRestoreItem)
	case id == RestoreServers && !names.ValidHost(name), id == RestoreDevices && !names.ValidAccount(name),
		id == RestoreAgents && !policydoc.ValidAgentName(name) && !names.ValidDelegationID(name):
		return fmt.Errorf("%q is no %s name: %w", name, id, ErrRestoreItem)
	}
	return nil
}

// Dismissal is the owner's "don't need it" for an item of the checklist, which hides what the removals up to Version took, and
// not what a later one takes again. Name is "" for an item with none.
type Dismissal struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Version uint64 `json:"version"`
}

// Dismiss records that the item of id and name is dismissed for the removals up to version, keeping the newer version so that a
// dismissal never shrinks what it hides, and reports whether it changed s. The caller saves, and has held id and name to
// [CheckRestoreItem].
func (s *State) Dismiss(id, name string, version uint64) bool {
	i := slices.IndexFunc(s.Dismissed, func(d Dismissal) bool { return d.ID == id && d.Name == name })
	switch {
	case i < 0:
		s.Dismissed = append(s.Dismissed, Dismissal{ID: id, Name: name, Version: version})
	case s.Dismissed[i].Version < version:
		s.Dismissed[i].Version = version
	default:
		return false
	}
	return true
}

func (s State) validateDismissed() error {
	if len(s.Dismissed) > maxChecklistItems {
		return fmt.Errorf("it holds %d dismissed items, and at most %d can exist", len(s.Dismissed), maxChecklistItems)
	}
	for i, d := range s.Dismissed {
		switch err := CheckRestoreItem(d.ID, d.Name); {
		case err != nil:
			return fmt.Errorf("a dismissed item: %w", err)
		case d.Version == 0:
			return fmt.Errorf("the dismissed item %s %q has no version", d.ID, d.Name)
		case slices.ContainsFunc(s.Dismissed[:i], func(e Dismissal) bool { return e.ID == d.ID && e.Name == d.Name }):
			return fmt.Errorf("the item %s %q is dismissed twice", d.ID, d.Name)
		}
	}
	return nil
}

const (
	RecoveryFormApp      = "app"
	RecoveryFormTerminal = "terminal"
)

// RecoveryPosted reports whether s keeps an ID of the drops' records ([State.RecoveryKept]), whose records may then be in
// force.
func (s State) RecoveryPosted() bool { return len(s.RecoveryKept) > 0 }

// RemovalRecord is what a device keeps of a removal that `tilism key revoke` started, until that form's own run ends it. The
// removal's phase is never stored: it is read from this record and the chain.
type RemovalRecord struct {
	Label     string   `json:"label"`
	Lost      string   `json:"lost"`
	Keep      []string `json:"keep,omitempty"`
	DropCarry bool     `json:"drop_carry,omitempty"`
}

func (r RemovalRecord) validate() error {
	switch {
	case !names.ValidAccount(r.Label):
		return fmt.Errorf("the removal's label %q is no label of an admin key", r.Label)
	case !names.ValidFingerprint(r.Lost):
		return fmt.Errorf("the removal's lost key %q is no fingerprint", r.Lost)
	case slices.ContainsFunc(r.Keep, func(k string) bool { return !names.ValidAccount(k) || k == r.Label }):
		return fmt.Errorf("the removal keeps a label that is no label of an admin key or is the lost one's")
	case len(slices.Compact(slices.Sorted(slices.Values(r.Keep)))) != len(r.Keep):
		return errors.New("the removal keeps a label twice")
	}
	return nil
}

// EndRemoval ends the removal whose record s holds, once its policy landed and the coordinator answered all that it posts and
// uploads, and dismisses the `devices` item of the record's label, because the chain doesn't say which device the owner lost.
// The marks of the recovery record stay. The caller saves.
func (s *State) EndRemoval() {
	if s.Removal == nil {
		return
	}
	label := s.Removal.Label
	if r := s.Recovery; r != nil && r.Drops != nil {
		s.LetGoKept(r.Drops.Records...)
		s.Dismiss(RestoreDevices, label, r.Drops.Version)
	}
	s.LetGoDrops()
	s.ClearRecoveryLost()
	s.Removal = nil
}

func (s State) validateChecklist() error {
	if err := s.validateDismissed(); err != nil {
		return err
	}
	if s.Removal != nil {
		if err := s.Removal.validate(); err != nil {
			return err
		}
	}
	if s.RemovalWalk != nil {
		if err := s.RemovalWalk.validate(); err != nil {
			return fmt.Errorf("the walk of the chain that status kept: %w", err)
		}
	}
	if s.RecoveryForm != "" && s.RecoveryForm != RecoveryFormApp && s.RecoveryForm != RecoveryFormTerminal {
		return fmt.Errorf("it names a recovery form %q, which is not %q or %q", s.RecoveryForm, RecoveryFormApp, RecoveryFormTerminal)
	}
	return nil
}
