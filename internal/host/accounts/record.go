package accounts

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// recordLimits hold a record of every pair that a grants document of the largest size can ask for, and no more.
var recordLimits = canon.Limits{MaxBytes: 8 << 20, MaxDepth: 3, MaxKey: 16, MaxString: 64, MaxEntries: 1 << 16, MaxValues: 1 << 19, MaxHeld: 24 << 20}

func validate(r Record) error {
	for _, p := range append(append([]rootgroups.Pair(nil), r.Applied...), r.Ours...) {
		if !names.ValidAccount(p.Account) || !names.ValidAccount(p.Group) {
			return errors.New("a pair does not name an account and a group")
		}
	}
	for _, a := range r.Created {
		if !names.ValidAccount(a) {
			return fmt.Errorf("created holds %s, which is not an account name", canon.Quote([]byte(a)))
		}
	}
	return nil
}

// Record is changed by these 3 methods and by nothing else. None writes into a backing array that a copy of the Record
// shares, so a copy that was taken first is unchanged.

// Before records s ahead of its run: the account that CreateAccount makes goes into Created and the pair that AddToGroup
// adds goes into Ours, each once. A removal records nothing here, since the pair leaves Ours only once the removal ran
// ([Record.Ran]).
func (r *Record) Before(s Step) bool {
	switch p := (rootgroups.Pair{Account: s.Account, Group: s.Group}); {
	case s.Kind == CreateAccount && !slices.Contains(r.Created, s.Account):
		r.Created = append(slices.Clip(r.Created), s.Account)
	case s.Kind == AddToGroup && !slices.Contains(r.Ours, p):
		r.Ours = append(slices.Clip(r.Ours), p)
	default:
		return false
	}
	return true
}

// Ran records that s ran: the pair that RemoveFromGroup took out of its group leaves Ours. It says whether r changed.
func (r *Record) Ran(s Step) bool {
	p := rootgroups.Pair{Account: s.Account, Group: s.Group}
	if s.Kind != RemoveFromGroup || !slices.Contains(r.Ours, p) {
		return false
	}
	r.Ours = slices.DeleteFunc(slices.Clone(r.Ours), func(o rootgroups.Pair) bool { return o == p })
	return true
}

// Forget takes the accounts that the host lacks out of Created, so that an account of the same name that someone else
// makes later is not taken for tilism's. It says whether r changed.
func (r *Record) Forget(lost []string) bool {
	kept := slices.DeleteFunc(slices.Clone(r.Created), func(a string) bool { return slices.Contains(lost, a) })
	if len(kept) == len(r.Created) {
		return false
	}
	r.Created = kept
	return true
}

// EncodeRecord is r as the bytes of state/accounts.json, in canon's form. It refuses a record that [DecodeRecord] would
// refuse, so that the file is never one that the next run takes for damage.
func EncodeRecord(r Record) ([]byte, error) {
	if err := validate(r); err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	return canon.Encode(&r)
}

// DecodeRecord reads the bytes of state/accounts.json. A name outside the grammar that a grants document holds is refused,
// so an edited record is never acted on.
func DecodeRecord(b []byte) (Record, error) { return canon.DecodeChecked(b, recordLimits, validate) }
