package hostanchor

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// MaxPolicyAnchor is the most bytes a policy anchor may have: 16 key lines of [names.MaxKeyLine] bytes, each backslash of a
// comment written as 2 bytes, and the rest. A smaller cap would refuse a legal anchor, and internal/host/runner's
// PolicyAnchorStdinMax is held equal to it.
const MaxPolicyAnchor = 33 << 10

// A key line is limited as written, and a comment may hold a backslash, which takes 2 bytes.
var policyLimits = canon.Limits{MaxBytes: MaxPolicyAnchor, MaxDepth: 2, MaxKey: 16, MaxString: 2 * names.MaxKeyLine, MaxEntries: bundle.MaxAdminKeys,
	MaxValues: bundle.MaxAdminKeys + 8, MaxHeld: 128 << 10}

// ErrPolicyAnchor is a policy anchor that a host must not store. Its text names the field and never quotes a key.
var ErrPolicyAnchor = errors.New("hostanchor: not a policy anchor")

// policyFile is the policy anchor as it travels. It has no v, because the 4 fields are the whole of [policydoc.Anchor]
// and the host refuses any other spelling.
type policyFile struct {
	AdminKeys []string `bundle:"admin_keys"`
	Hash      string   `bundle:"hash"`
	Threshold uint64   `bundle:"threshold"`
	Version   uint64   `bundle:"version"`
}

// DecodePolicyAnchor reads the policy anchor that `host add` sends to `tlmaccess-apply anchor-policy` and refuses with
// [ErrPolicyAnchor] one that is not canonical, has the wrong fields, or that [policydoc.CheckAnchor] refuses, whose error
// it wraps. It refuses an anchor that names no document, since a host that took one would follow a chain from whatever
// first document the coordinator served.
func DecodePolicyAnchor(raw []byte) (policydoc.Anchor, error) {
	var f policyFile
	if _, err := canon.Decode(raw, policyLimits, &f); err != nil {
		return policydoc.Anchor{}, fmt.Errorf("%w: %w", ErrPolicyAnchor, err)
	}
	return f.anchor()
}

// anchor is f once it has passed the rules of a policy anchor, and otherwise [ErrPolicyAnchor] wrapping
// [policydoc.ErrLimit], [policydoc.ErrKey], [policydoc.ErrQuorum] or [policydoc.ErrInvalid]. Here ErrQuorum is a refusal
// and is to be refused as one. The client paths that carry on past an ErrQuorum take it from policydoc.Check alone.
func (f policyFile) anchor() (policydoc.Anchor, error) {
	if f.Threshold > bundle.MaxAdminKeys { // backs up CheckAnchor's own check, which the int conversion below must not wrap past
		return policydoc.Anchor{}, fmt.Errorf("%w: %w", ErrPolicyAnchor, canon.Refuse(policydoc.ErrQuorum, "threshold %d is above the %d keys that an anchor may hold", f.Threshold, bundle.MaxAdminKeys))
	}
	a := policydoc.Anchor{Keys: f.AdminKeys, Threshold: int(f.Threshold), Version: f.Version, Hash: f.Hash}
	if err := policydoc.CheckAnchor(a); err != nil {
		return policydoc.Anchor{}, fmt.Errorf("%w: %w", ErrPolicyAnchor, err)
	}
	if a.Version == 0 {
		return policydoc.Anchor{}, fmt.Errorf("%w: %w", ErrPolicyAnchor, canon.Refuse(policydoc.ErrInvalid,
			"the anchor names no document, and a host follows the policy from the document that the owner's device published"))
	}
	return a, nil
}

// policyFileOf is a as it travels, alone or inside a join's answer ([EncodeAnswer]). a's threshold is not negative, which
// both callers check first.
func policyFileOf(a policydoc.Anchor) policyFile {
	return policyFile{AdminKeys: a.Keys, Hash: a.Hash, Threshold: uint64(a.Threshold), Version: a.Version} //nolint:gosec // G115: the callers refuse a negative threshold first
}

// EncodePolicyAnchor is the bytes of a, which [DecodePolicyAnchor] reads back as a. It refuses what DecodePolicyAnchor would
// refuse, so that the client never sends an anchor that the host must turn away.
func EncodePolicyAnchor(a policydoc.Anchor) ([]byte, error) {
	if a.Threshold < 0 {
		return nil, fmt.Errorf("%w: a threshold of %d is not a threshold", ErrPolicyAnchor, a.Threshold)
	}
	pf := policyFileOf(a)
	b, err := canon.Encode(&pf)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyAnchor, err)
	}
	if _, err := DecodePolicyAnchor(b); err != nil {
		return nil, err
	}
	return b, nil
}
