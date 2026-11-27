//go:build unix

package spool

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// PolicyName is outbox/policy.json, which tells sync what policy apply's follower holds so that sync knows what to ask the
// coordinator for. Apply writes it, and sync reads it every round.
const PolicyName = "policy.json"

const (
	policyHeldMode = 0o640
	policyHashLen  = len("sha256:") + 64
)

// PolicyHeld is the content of outbox/policy.json, which describes the policy document that apply's follower holds; sync
// takes it only as a hint. While Forked is set, sync asks for the held version with no if_not, so that apply can tell
// whether the coordinator's bytes are the held ones.
type PolicyHeld struct {
	Forked  bool
	Gone    bool
	Hash    string
	Head    uint64
	Version uint64
}

type wirePolicyHeld struct {
	Forked  bool   `bundle:"forked,omitempty"`
	Gone    bool   `bundle:"gone,omitempty"`
	Hash    string `bundle:"hash,omitempty"`
	Head    uint64 `bundle:"head,omitempty"`
	V       uint64 `bundle:"v"`
	Version uint64 `bundle:"version"`
}

var policyHeldLimits = canon.Limits{MaxBytes: 512, MaxDepth: 1, MaxKey: 8, MaxString: 128, MaxEntries: 6, MaxValues: 8, MaxHeld: 4 << 10}

// validate holds a policy.json to what apply writes. canon has already held every number to 2^53-1.
func (w wirePolicyHeld) validate() error {
	switch {
	case w.V != 1:
		return errors.New("v is not 1")
	case w.Version == 0:
		return errors.New("version is 0")
	case w.Hash != "" && (len(w.Hash) != policyHashLen || !strings.HasPrefix(w.Hash, "sha256:") || strings.Trim(w.Hash[len("sha256:"):], "0123456789abcdef") != ""):
		return errors.New("hash is not sha256: and 64 lower-case hex digits")
	case w.Gone && w.Head != 0:
		return errors.New("gone beside a head")
	}
	return nil
}

// EncodePolicyHeld is the bytes of policy.json for h, and an error for an h that [DecodePolicyHeld] would refuse, so that
// apply cannot write a file that sync then refuses.
func EncodePolicyHeld(h PolicyHeld) ([]byte, error) {
	b, err := canon.Encode(&wirePolicyHeld{Forked: h.Forked, Gone: h.Gone, Hash: h.Hash, Head: h.Head, V: 1, Version: h.Version})
	if err == nil {
		_, err = DecodePolicyHeld(b)
	}
	if err != nil {
		return nil, fmt.Errorf("spool: %s: %w", PolicyName, err)
	}
	return b, nil
}

// DecodePolicyHeld is the 1 reader of policy.json and takes only the canonical form of at most 512 bytes, so an unknown
// field, a version outside 1 to 2^53-1, a head above 2^53-1, a hash of any other spelling and a gone beside a head are
// refused.
func DecodePolicyHeld(b []byte) (PolicyHeld, error) {
	w, err := canon.DecodeChecked(b, policyHeldLimits, wirePolicyHeld.validate)
	if err != nil {
		return PolicyHeld{}, fmt.Errorf("spool: %s: %w", PolicyName, err)
	}
	return PolicyHeld{Forked: w.Forked, Gone: w.Gone, Hash: w.Hash, Head: w.Head, Version: w.Version}, nil
}

func (s *Spool) WritePolicyHeld(h PolicyHeld) error {
	b, err := EncodePolicyHeld(h)
	if err != nil {
		return err
	}
	return writeAtomic(s.outbox, PolicyName, b, policyHeldMode, s.l.RootUID, s.l.SyncGID)
}

func (s *Spool) RemovePolicyHeld() error {
	return errors.Join(unlinkFile(s.outbox, PolicyName), syncDirFD(s.outbox, "outbox"))
}

// PolicyHeld reads outbox/policy.json as [SyncSide.PolicyHeld] reads it. A host that has none gives an error that Is
// os.ErrNotExist.
func (s *Spool) PolicyHeld() (PolicyHeld, error) { return readPolicyHeld(s.outbox, s.l.RootUID) }

// PolicyHeld reads outbox/policy.json under the outbox's open rules: a regular file of root with 1 link, at most 512
// bytes, in the form that [DecodePolicyHeld] takes. A missing file is an error that Is os.ErrNotExist, as on a host with
// no policy follower.
func (s *SyncSide) PolicyHeld() (PolicyHeld, error) { return readPolicyHeld(s.outbox, s.l.RootUID) }

func readPolicyHeld(outbox, owner int) (PolicyHeld, error) {
	b, err := readRegular(outbox, PolicyName, owner, int64(policyHeldLimits.MaxBytes))
	if err != nil {
		return PolicyHeld{}, fmt.Errorf("spool: outbox %s: %w", PolicyName, err)
	}
	return DecodePolicyHeld(b)
}
