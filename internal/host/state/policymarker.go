package state

import (
	"context"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// policyMarkerName is the host's policy marker, which only the policy pass writes and `anchor-policy` and a tenant change
// remove.
const policyMarkerName = "policy-marker.json"

// PolicyMarker is what apply keeps of sync's marker from each `GetPolicy` answer and of what the policy pass found since.
// Forked is set by the pass and no marker clears it, and Head and Gone can only stop signing, never supply a document or
// version.
type PolicyMarker struct {
	Forked, Gone bool
	Head         uint64
}

// Allows is whether the marker lets the host sign at follower version held: it needs a head that is not gone or forked and
// that the follower has reached. It reads no time, which sync relies on; if it ever does, sync must stage the marker again
// before that time ages out.
func (m PolicyMarker) Allows(held uint64) bool {
	return !m.Gone && !m.Forked && m.Head != 0 && held >= m.Head
}

type policyMarkerFile struct {
	Forked bool   `bundle:"forked,omitempty"`
	Gone   bool   `bundle:"gone,omitempty"`
	Head   uint64 `bundle:"head,omitempty"`
}

var policyMarkerLimits = canon.Limits{MaxBytes: 128, MaxDepth: 1, MaxKey: 8, MaxString: 8, MaxEntries: 3, MaxValues: 4, MaxHeld: 4 << 10}

func (f policyMarkerFile) validate() error {
	if f.Gone && f.Head != 0 {
		return errors.New("gone beside a head")
	}
	return nil
}

func decodePolicyMarker(b []byte) (PolicyMarker, error) {
	f, err := canon.DecodeChecked(b, policyMarkerLimits, policyMarkerFile.validate)
	return PolicyMarker(f), err
}

// PolicyMarker is the marker that the host keeps, and false when it holds none, which signs nothing. A file that does not
// decode is [ErrDamaged] and never read as no marker, since every run would then overwrite the evidence of a fork.
func (s *Store) PolicyMarker(ctx context.Context) (PolicyMarker, bool, error) {
	return read(ctx, s, policyMarkerName, decodePolicyMarker)
}

// SetPolicyMarker replaces the host's marker with m. The caller holds the lock, as for every write of the store.
func (s *Store) SetPolicyMarker(ctx context.Context, m PolicyMarker) error {
	f := policyMarkerFile(m)
	err := f.validate()
	var b []byte
	if err == nil {
		b, err = canon.Encode(&f)
	}
	return s.put(ctx, policyMarkerName, b, err)
}

func (s *Store) DropPolicyMarker(ctx context.Context) error { return s.remove(ctx, policyMarkerName) }
