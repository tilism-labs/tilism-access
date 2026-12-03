package testvectors

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	ClosureTenant     = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	ClosureServiceURL = "https://coordinator.example.com:8443"
	ClosureServicePin = "sha256:abababababababababababababababababababababababababababababababab"
	// ClosureNow is the coordinator's clock in Unix seconds, the example's iat.
	ClosureNow = 1_800_000_000
)

const ClosureStoredRole = "stored"

// ClosureStored is what the coordinator of a closure case holds for its tenant: the Hash and version of its policy
// head, or the fingerprints of its anchor's admin keys in the anchor's order. Its fields are in the order RFC 8785
// writes them.
type ClosureStored struct {
	Anchor  []string `bundle:"anchor,omitempty"`
	Head    string   `bundle:"head,omitempty"`
	Version uint64   `bundle:"version,omitempty"`
}

var storedLimits = canon.Limits{MaxBytes: 2 << 10, MaxDepth: 2, MaxKey: 8, MaxString: 128, MaxEntries: 16, MaxValues: 20, MaxHeld: 16 << 10}

var ErrNoStored = errors.New("testvectors: the closure case names no stored head or anchor")

// ClosureStored reads the stored state that a closure case names. It fails for a case that names none and for a file
// that is not canonical JSON of [ClosureStored].
func (c Case) ClosureStored() (ClosureStored, error) {
	raw := c.File(ClosureStoredRole)
	if raw == nil {
		return ClosureStored{}, ErrNoStored
	}
	var s ClosureStored
	if _, err := canon.Decode(raw, storedLimits, &s); err != nil {
		return ClosureStored{}, err
	}
	return s, nil
}
