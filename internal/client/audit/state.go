// Package audit is the owner's device check of the activity log. This file is the device's state for 1 tenant and the rules
// that every state that is read or written meets.
package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
)

const StateFile = localstate.AuditStateFile

// Version is the format of the state that this build reads and writes. A file with another version is refused and never read
// as a fresh state, because a fresh state makes the next run a first check.
const Version = 1

const (
	// MaxKeptRows is the most kept rows, and MaxListed the most listed missing reports across the host entries. The other
	// lists of the state take the same cap, and [maxStateBytes] bounds their sum.
	MaxKeptRows = 262_144
	MaxListed   = MaxKeptRows
	MaxHosts    = 4096

	maxList = MaxKeptRows
)

// A write over maxStateBytes is refused, and a read stops 1 byte past it.
const (
	maxStateBytes = 300 << 20
	maxStateHeld  = 315 << 20
)

// stateLimits are the canonical decoder's caps for the file. Every value is at least 1 byte, so the byte cap bounds the value
// count. The longest string is a signature, 4,096 bytes as armored text, so 2 times that covers its escapes.
var stateLimits = canon.Limits{
	MaxBytes: maxStateBytes, MaxDepth: 8, MaxKey: 24, MaxString: 2 * maxSig, MaxEntries: maxList,
	MaxValues: maxStateBytes, MaxHeld: maxStateHeld,
}

const maxSig = 4096

// SignedHead is a head as the coordinator served it: the payload that the signature covers, the armored signature and the
// key line that signed. The device keeps it so that it can verify it again.
type SignedHead struct {
	Key     string `bundle:"key"`
	Payload string `bundle:"payload"`
	Sig     string `bundle:"sig"`
}

func (h SignedHead) validate() error {
	switch {
	case h.Payload == "" || len(h.Payload) > auditlog.MaxHeadPayload:
		return errors.New("audit: a stored head has a payload of no size or over the cap")
	case h.Sig == "" || len(h.Sig) > maxSig:
		return errors.New("audit: a stored head has a signature of no size or over the cap")
	case !names.KeyText(h.Key) || len(h.Key) > names.MaxKeyLine:
		return errors.New("audit: a stored head has a key line that is no key text")
	}
	return nil
}

// HeldHead is the head that the device has checked up to, as its signed bytes and payload, with its floor version: the
// newest policy version that the device had verified when it fetched that head.
type HeldHead struct {
	Floor  uint64     `bundle:"floor"`
	Hash   string     `bundle:"hash"`
	Seq    uint64     `bundle:"seq"`
	Signed SignedHead `bundle:"signed"`
	Tenant string     `bundle:"tenant"`
	TS     uint64     `bundle:"ts"`
}

func (h HeldHead) Head() auditlog.Head {
	return auditlog.Head{Hash: h.Hash, Seq: h.Seq, Tenant: h.Tenant, TS: h.TS}
}

// validate holds the head's members to the payload that they were read from, so that the 2 can't disagree.
func (h HeldHead) validate() error {
	if err := h.Signed.validate(); err != nil {
		return err
	}
	payload, err := auditlog.EncodeHead(h.Head())
	if err != nil {
		return fmt.Errorf("audit: the held head's members are no head: %w", err)
	}
	if !bytes.Equal(payload, []byte(h.Signed.Payload)) {
		return errors.New("audit: the held head's members are not its payload")
	}
	if h.Floor == 0 {
		return errors.New("audit: the held head has no floor version")
	}
	return nil
}

// RoutineCA is a routine CA key that a verified policy version named, as its fingerprint, with its operator: "" for the
// vendor and "customer" for the owner.
type RoutineCA struct {
	Fingerprint string `bundle:"fingerprint"`
	Operator    string `bundle:"operator,omitempty"`
}

// DropBound is an agent key that the device has seen dropped, by fingerprint. Once it has a bound, Bounded is true and Seq is
// the `seq` of the first head after which the key fails the issuance check, and a restart sets the bound to 0.
type DropBound struct {
	Bounded     bool   `bundle:"bounded,omitempty"`
	Fingerprint string `bundle:"fingerprint"`
	Seq         uint64 `bundle:"seq,omitempty"`
}

// KeptRow is a row of `cert.issued` that the device keeps for the login check. The times are Unix seconds as the row's clear
// gives them, which a decimal string carries because they can pass 2^53-1.
type KeptRow struct {
	CA          string `bundle:"ca"`
	CertFP      string `bundle:"cert_fp"`
	FirstCheck  bool   `bundle:"first_check,omitempty"`
	KeyID       string `bundle:"key_id"`
	Passed      bool   `bundle:"passed,omitempty"`
	ScopeFrom   uint64 `bundle:"scope_from"`
	ScopeTo     uint64 `bundle:"scope_to"`
	Serial      uint64 `bundle:"serial,decimal"`
	ValidAfter  uint64 `bundle:"valid_after,decimal"`
	ValidBefore uint64 `bundle:"valid_before,decimal"`
}

func (r KeptRow) validate() error {
	switch {
	case !names.ValidFingerprint(r.CA) || !names.ValidFingerprint(r.CertFP):
		return errors.New("audit: a kept row has a key that is no fingerprint")
	case !names.Text(r.KeyID, 1, 128):
		return errors.New("audit: a kept row has a key ID of no size or over 128 bytes, or one that is not printable")
	case r.ScopeFrom == 0 || r.ScopeFrom > r.ScopeTo:
		return errors.New("audit: a kept row has a scope that is empty")
	case r.ValidBefore <= r.ValidAfter:
		return errors.New("audit: a kept row ends no later than it starts")
	}
	return nil
}

type Applied struct {
	LoginSeq uint64 `bundle:"login_seq,omitempty"`
	Proof    bool   `bundle:"proof,omitempty"`
	TS       uint64 `bundle:"ts"`
}

// Pending is a login report that the device needs and lacks: the `ts` of the first verified applied report that named a
// `login_seq` at or above Seq, and the device's clock when it verified that report, both in microseconds.
type Pending struct {
	NamedTS    uint64 `bundle:"named_ts"`
	Seq        uint64 `bundle:"seq"`
	VerifiedAt uint64 `bundle:"verified_at"`
}

// Judged is a report above the last judged `seq` that the device has judged, with the members that a later run follows the
// chain through it by. The `ts` are microseconds, and PrevNonempty is 0 for none.
type Judged struct {
	PrevNonempty   uint64 `bundle:"prev_nonempty,omitempty"`
	PrevNonemptyTS uint64 `bundle:"prev_nonempty_ts,omitempty"`
	Seq            uint64 `bundle:"seq"`
	TS             uint64 `bundle:"ts"`
}

// Listed is a report that the device has listed in a run of missing reports, with the `ts` that coverage took for it, in
// microseconds.
type Listed struct {
	Seq uint64 `bundle:"seq"`
	TS  uint64 `bundle:"ts"`
}

// LoginCount is the most times that a login, by its [hostreport.LoginID], appears in any 1 of the reports whose counts the
// device keeps.
type LoginCount struct {
	ID    string `bundle:"id"`
	Times uint64 `bundle:"times"`
}

// Host is the host entry of a host name and its report key. Times are microseconds, except DropMark, which is in Unix seconds as
// the row gives it so that it compares with a login's row directly, and a time or a `seq` of 0 is none.
type Host struct {
	Applied       *Applied     `bundle:"applied,omitempty"`
	Counts        []LoginCount `bundle:"counts,omitempty,max=262144"`
	DropMark      uint64       `bundle:"drop_mark,omitempty,decimal"`
	Judged        []Judged     `bundle:"judged,omitempty,max=262144"`
	JudgedThrough uint64       `bundle:"judged_through,omitempty"`
	Key           string       `bundle:"key"`
	LastJudgedSeq uint64       `bundle:"last_judged_seq,omitempty"`
	LastJudgedTS  uint64       `bundle:"last_judged_ts,omitempty"`
	Listed        []Listed     `bundle:"listed,omitempty,max=262144"`
	Name          string       `bundle:"name"`
	Pending       []Pending    `bundle:"pending,omitempty,max=262144"`
	ProofApplied  *Applied     `bundle:"proof_applied,omitempty"`
	ProofSeen     bool         `bundle:"proof_seen,omitempty"`
	ReusedFrom    uint64       `bundle:"reused_from,omitempty"`
	ReusedNumbers bool         `bundle:"reused_numbers,omitempty"`
}

func (h Host) validate() error {
	switch {
	case !names.ValidHost(h.Name):
		return errors.New("audit: a host entry has a name that is no host name")
	case !names.KeyText(h.Key) || len(h.Key) > names.MaxKeyLine:
		return fmt.Errorf("audit: the host entry of %s has a report key that is no key text", h.Name)
	case h.ReusedNumbers != (h.ReusedFrom != 0):
		return fmt.Errorf("audit: the host entry of %s has reused report numbers with no time, or a time with none", h.Name)
	case h.ProofApplied != nil && !h.ProofApplied.Proof:
		return fmt.Errorf("audit: the newest applied report with login-proof of %s has no login-proof", h.Name)
	}
	return nil
}

// State is the device's state for 1 tenant, in UTC microseconds unless a member says otherwise. RefusalStands, and not the open set, answers whether a refusal stands, because the owner may dismiss a refusal entry and a flood of groups
// may turn it into an overflow count.
type State struct {
	AnchorHash    string      `bundle:"anchor_hash,omitempty"`
	AnchorVersion uint64      `bundle:"anchor_version,omitempty"`
	Checked       bool        `bundle:"checked,omitempty"`
	DropBounds    []DropBound `bundle:"drop_bounds,omitempty,max=262144"`
	FirstCheckSeq uint64      `bundle:"first_check_seq,omitempty"`
	Held          *HeldHead   `bundle:"held,omitempty"`
	Hosts         []Host      `bundle:"hosts,omitempty,max=4096"`
	Kept          []KeptRow   `bundle:"kept,omitempty,max=262144"`
	LastRun       uint64      `bundle:"last_run,omitempty"`
	Open          OpenSet     `bundle:"open"`
	RefusalStands bool        `bundle:"refusal_stands,omitempty"`
	RefusedFirst  *SignedHead `bundle:"refused_first,omitempty"`
	RefusedLatest *SignedHead `bundle:"refused_latest,omitempty"`
	RoutineCAs    []RoutineCA `bundle:"routine_cas,omitempty,max=262144"`
	Start         uint64      `bundle:"start,omitempty"`
	Version       int64       `bundle:"version"`
}

func New() State { return State{Version: Version} }

func (s State) validate() error {
	if s.Version != Version {
		return fmt.Errorf("audit: it is version %d, and this Tilism Access reads version %d", s.Version, Version)
	}
	if s.Checked != (s.FirstCheckSeq != 0) {
		return errors.New("audit: the first check's seq is set exactly when a chain check has completed, and it is not")
	}
	if (s.AnchorVersion == 0) != (s.AnchorHash == "") || s.AnchorHash != "" && !names.ValidPreviousHash(s.AnchorHash) {
		return errors.New("audit: the anchor of the policy record is a version and a hash together, or none")
	}
	if err := errors.Join(s.validateHeads(), s.validateLists(), s.Open.validate()); err != nil {
		return err
	}
	return s.validateHosts()
}

func (s State) validateHeads() error {
	var errs []error
	if s.Held != nil {
		errs = append(errs, s.Held.validate())
	}
	for _, h := range []*SignedHead{s.RefusedFirst, s.RefusedLatest} {
		if h != nil {
			errs = append(errs, h.validate())
		}
	}
	return errors.Join(errs...)
}

func (s State) validateLists() error {
	seenCA := make(map[RoutineCA]bool, len(s.RoutineCAs))
	for _, ca := range s.RoutineCAs {
		if !names.ValidFingerprint(ca.Fingerprint) || (ca.Operator != "" && ca.Operator != names.OperatorCustomer) || seenCA[ca] {
			return errors.New("audit: the routine CA keys hold a fingerprint that is none, an operator that is none, or a key twice")
		}
		seenCA[ca] = true
	}
	seenDrop := make(map[string]bool, len(s.DropBounds))
	for _, d := range s.DropBounds {
		if !names.ValidFingerprint(d.Fingerprint) || seenDrop[d.Fingerprint] || (!d.Bounded && d.Seq != 0) {
			return errors.New("audit: the drop bounds hold a fingerprint that is none, a key twice, or a seq with no bound")
		}
		seenDrop[d.Fingerprint] = true
	}
	for _, r := range s.Kept {
		if err := r.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s State) validateHosts() error {
	type entry struct{ name, key string }
	seen := make(map[entry]bool, len(s.Hosts))
	listed := 0
	for _, h := range s.Hosts {
		if err := h.validate(); err != nil {
			return err
		}
		k := entry{h.Name, h.Key}
		if seen[k] {
			return fmt.Errorf("audit: 2 host entries of %s have 1 report key", h.Name)
		}
		seen[k] = true
		listed += len(h.Listed)
	}
	if listed > MaxListed {
		return fmt.Errorf("audit: %d listed reports, and the cap is %d", listed, MaxListed)
	}
	return nil
}

// Store is the file of the state, and it takes no lock of its own. Its caller holds the mode lock and then the owner lock
// ([keys.Admin.LockedState]) from the read to the write, so a state that was read is the state that a write replaces.
// Nothing else writes the file.
type Store struct{ path string }

// Open reads the state from the owner state directory owner, and with no state file it is the state of a device that has checked
// nothing. A file that can't be read whole, is not canonical, is over the cap or has another version is an error and never a
// fresh state, because a fresh state would make the next run a first check.
func Open(owner string) (*Store, State, error) { return openCapped(owner, maxStateBytes) }

func openCapped(owner string, limit int64) (*Store, State, error) {
	path := filepath.Join(owner, localstate.AuditDir, StateFile)
	raw, err := localstate.ReadRegularFile(path, limit)
	if errors.Is(err, fs.ErrNotExist) {
		return &Store{path}, New(), nil
	}
	if err != nil {
		return nil, State{}, fmt.Errorf("audit: the audit state can't be read whole: %w", err)
	}
	s, err := canon.DecodeChecked(raw, stateLimits, State.validate)
	if err != nil {
		return nil, State{}, fmt.Errorf("audit: %s is not a state this Tilism Access reads, so no check ran: %w", StateFile, err)
	}
	return &Store{path}, s, nil
}

// Save replaces the file with s, whole or not at all ([localstate.WriteFile]). It refuses a state that [Open] would refuse, so
// that the device never writes a file that it can't read.
func (st *Store) Save(s State) error {
	if err := s.validate(); err != nil {
		return err
	}
	raw, err := canon.Encode(&s)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if len(raw) > maxStateBytes {
		return fmt.Errorf("audit: the state is %d bytes, and the cap is %d: %w", len(raw), maxStateBytes, localstate.ErrTooLarge)
	}
	return localstate.WriteFile(st.path, raw)
}
