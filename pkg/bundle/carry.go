package bundle

import (
	"cmp"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// PlanCarry runs on input that a request carries, so it bounds that input by what a policy and a coordinator may hold
// before its first loop.
const (
	maxPolicyServers = 4096
	// maxCarryServers is the most servers that a change names: the servers of head and of next, 2 sets of
	// [maxPolicyServers].
	maxCarryServers = 2 * maxPolicyServers
	// maxDropped is the most keys that a change can drop: 16 admin keys, 16 read keys and the narrowing key.
	maxDropped = 2*MaxAdminKeys + 1
)

// DroppedKey is a key of the policy head that the next policy drops, with the role whose records it signs: "owner",
// "agent", "narrowing" or "delegated:<id>" for a key of a delegation. A delegate's records are never carried, and only
// [ListDroppedRecords] takes its key.
type DroppedKey struct {
	Role string
	Key  ssh.PublicKey
}

// CarryChange is what the carry reads of a change of policy, from head to next. This package never reads a policy
// document.
type CarryChange struct {
	Tenant  string
	Dropped []DroppedKey
	// HeadKeys and NextKeys are the projections of the 2 policies that name each role's keys and the admin threshold. No
	// account is in them, so no principal is an admin principal by either.
	HeadKeys, NextKeys Grants
	// PolicyKeys are the keys of every key field of next, which the pair of the agents' removed keys may not revoke by
	// secret. NextKeys lacks the sync keys, the relay key and the revoked host keys.
	PolicyKeys []ssh.PublicKey
}

// ThresholdAbove1 reports whether either policy has an admin_threshold above 1, where the tool carries nothing.
func (c CarryChange) ThresholdAbove1() bool {
	return c.HeadKeys.AdminThreshold > 1 || c.NextKeys.AdminThreshold > 1
}

type CarryServer struct {
	Name           string
	InHead, InNext bool
	// Head is the server's grants document under head, or nil when the caller holds none or InHead is false.
	Head *Grants
	// Next is the server's bundle under next, or for a helper the base of a server that its request carries no bundle for,
	// or nil when the caller holds neither or InNext is false.
	Next *Grants
	// Bundled is true when Next is a bundle that the request carries and not a base. The check on the pair of the agents that
	// a change drops reads it, and needs a bundle for every server of next.
	Bundled bool
}

// judged reports whether the carry has the documents it needs: both for a server of both, and its own for a server that
// only next holds.
func (s CarryServer) judged() bool { return s.Next != nil && (!s.InHead || s.Head != nil) }

type CarryInput struct {
	Change CarryChange
	// Records are every record of the tenant that the caller holds, each with the keys whose signatures verified over its
	// bytes in its namespace.
	Records []Stored
	Servers []CarryServer
	// Clock, when it is not zero, leaves out a record that [Spent] reports by it and marks an entry that no longer counts
	// by it, with the 7 days of grace. A helper leaves it zero, so that a skew between clocks cannot refuse an honest
	// pair.
	Clock time.Time
}

type CarryCase uint8

const (
	// CaseNoSigner is case 1: no key of the record's role in next signed it.
	CaseNoSigner CarryCase = 1
	// CaseBelowNeed is case 2: keys of its role in next signed it, but fewer than an entry or a retire needs by next.
	CaseBelowNeed CarryCase = 2
)

// CarryReason is why an entry or a retire is not carried. [ReasonNone] is for one that is.
type CarryReason uint8

// The reasons, in the order that a verdict reads them: the threshold first, since it holds whatever else is true.
const (
	ReasonNone CarryReason = iota
	// ReasonThreshold is an admin_threshold above 1 in head or in next, so nothing is carried.
	ReasonThreshold
	// ReasonExpired is an entry that no longer counts by the clock, 7 days of grace included.
	ReasonExpired
	// ReasonTargetNotServed is a retire whose target the caller holds no record of.
	ReasonTargetNotServed
	// ReasonNoJudgedServer is an item with no judged server of its scope where step 1 leaves its record in.
	ReasonNoJudgedServer
	// ReasonDidNotAct is an item that did not act under head on a judged server, where the verdict names that server.
	ReasonDidNotAct
	// ReasonRenderSkips is an entry that render would skip by next's grants document on a judged server, judged as an
	// entry of its original role with 1 signature.
	ReasonRenderSkips
	// ReasonOwnerRow is an entry that the owner may not revoke by next's grants document on a judged server.
	ReasonOwnerRow
)

// Verdict is what the carry decides of 1 entry or 1 retire of a listed record. ActedOn, CarryOn and LapsesOn may be the
// very list that another verdict or field holds, so a caller that writes to an element copies the list first.
type Verdict struct {
	// ActedOn are the judged servers, in name order, where it acted under head and step 1 leaves its record in. A server
	// that step 1 skips is still judged for Carried, so it can refuse the item, but it is never named here.
	ActedOn []string
	// Carried is true when the owner's records sign it again, on the servers of CarryOn.
	Carried bool
	// CarryOn are the servers where it is carried, in name order: every judged server of its scope where step 1 leaves its
	// record in, and where it is a retire, that its target applies to.
	CarryOn []string
	// LapsesOn are the servers of ActedOn, in name order, where its revocation stops when the change takes effect unless the owner's records carry
	// it. A carried item lapses on these servers once the owner leaves it out at step 4.
	LapsesOn []string
	// LapsesSomewhere is true when it lapses by LapsesOn's rule on at least 1 judged server, whether or not it acted there.
	// It is always true in case 1, even when no server is judged, and it reads neither the carry nor the clock.
	LapsesSomewhere bool
	// Reason is why it is not carried, and ReasonNone when it is. ReasonServer is the first judged server in name order
	// that the reason names, for ReasonDidNotAct, ReasonRenderSkips and ReasonOwnerRow, and "" for any other.
	Reason       CarryReason
	ReasonServer string
}

type EntryVerdict struct {
	Verdict
	Target Target
	// Counts is false for an entry that has stopped counting by the clock, which the description leaves out.
	Counts bool
}

type RetireVerdict struct {
	Verdict
	// Target is the ID of the record that it retires, and Served says whether the caller holds that record.
	Target string
	Served bool
}

// Skip is a judged server where step 1 leaves a record out because a retire ended it there.
type Skip struct {
	Server string
	// By is the ID of the record that holds the retire, for a server that only next holds. It is "" for a server of both,
	// where the walk decides and no one retire is named.
	By string
}

// DroppedRecord is 1 record that the change lists, with a verdict for each of its entries and retires, by position.
type DroppedRecord struct {
	ID, Role, Scope string
	Case            CarryCase
	// Judged are the servers of next in the record's scope that the carry judges, and Unjudged the ones that it cannot, in
	// name order. A server that only head holds is in neither, because it does not narrow a carry.
	Judged, Unjudged []string
	Skipped          []Skip
	Entries          []EntryVerdict
	Retires          []RetireVerdict
}

// CoversScope reports whether servers, the CarryOn of 1 of the record's items, are every server of next that the
// record's scope reaches. An item that is not carried there goes to the servers one by one, so that a record never
// reaches a server that no one judged.
func (d DroppedRecord) CoversScope(servers []string) bool {
	return len(servers) == len(d.Judged)+len(d.Unjudged)
}

// Plan is what the change lists and what of it the owner's records sign again.
type Plan struct {
	// Records are the listed records in ascending ID order.
	Records []DroppedRecord
}

func (p Plan) Find(id string) *DroppedRecord {
	i, ok := slices.BinarySearchFunc(p.Records, id, func(r DroppedRecord, id string) int { return cmp.Compare(r.ID, id) })
	if !ok {
		return nil
	}
	return &p.Records[i]
}

// PlanCarry decides which records a policy change that drops a key that signs records lists, and on which servers each entry and retire is carried.
// It reads no clock, does no I/O and signs nothing, so the owner's tool and a helper agree. Too many servers, records or dropped keys are an
// [ErrLimit], a record of another tenant [ErrScope] and a record held twice [ErrDuplicateID].
func PlanCarry(in CarryInput) (Plan, error) {
	if err := in.check(); err != nil {
		return Plan{}, err
	}
	run, err := newCarryRun(in)
	if err != nil {
		return Plan{}, err
	}
	return run.plan(), nil
}

// checkCarryBounds refuses more servers than 2 policies hold, and more records than a coordinator stores for each server
// of either policy ([serverCarryRecords]), and for at least 1. Retired records, which no total counts, are not in it, so a
// tenant that has retired many records of 1 server can pass it.
func checkCarryBounds(servers, records int) error {
	perServer := serverCarryRecords()
	switch {
	case servers > maxCarryServers:
		return refuse(ErrLimit, "%d servers, and a change names at most %d", servers, maxCarryServers)
	case records > max(servers, 1)*perServer:
		return refuse(ErrLimit, "%d records, and a coordinator stores %d for each of %d servers", records, perServer, max(servers, 1))
	}
	return nil
}

// check bounds the input, and then refuses what no caller could have built.
func (in CarryInput) check() error {
	if err := checkCarryBounds(len(in.Servers), len(in.Records)); err != nil {
		return err
	}
	if len(in.Change.Dropped) > maxDropped {
		return refuse(ErrLimit, "%d dropped keys, and a policy holds %d", len(in.Change.Dropped), maxDropped)
	}
	if err := in.Change.check(); err != nil {
		return err
	}
	return in.checkServers()
}

// check refuses a change that no policy pair could have made.
func (c CarryChange) check() error {
	if !names.ValidTenant(c.Tenant) {
		return refuse(ErrName, "tenant %s", quote([]byte(c.Tenant)))
	}
	if len(c.Dropped) == 0 {
		return refuse(ErrInvalid, "the change drops no key that signs records")
	}
	for i, d := range c.Dropped {
		switch {
		case d.Role != "owner" && d.Role != "agent" && d.Role != "narrowing":
			return refuse(ErrInvalid, "dropped key %d is of role %s, and only an owner, agent or narrowing key is carried", i, quote([]byte(d.Role)))
		case d.Key == nil:
			return refuse(ErrKey, "dropped key %d is nil", i)
		}
	}
	for _, g := range []Grants{c.HeadKeys, c.NextKeys} {
		switch {
		case g.Tenant != c.Tenant:
			return refuse(ErrScope, "a policy of tenant %s, and the change is for tenant %s", quote([]byte(g.Tenant)), quote([]byte(c.Tenant)))
		case g.AdminThreshold < 1 || g.AdminThreshold > MaxThreshold:
			return refuse(ErrInvalid, "an admin_threshold of %d", g.AdminThreshold)
		}
	}
	return nil
}

// checkServers refuses a server that no caller could have built, such as a bad or repeated name or a document of
// another tenant or server.
func (in CarryInput) checkServers() error {
	seen := make(map[string]bool, len(in.Servers))
	for _, s := range in.Servers {
		switch {
		case !ValidServer(s.Name):
			return refuse(ErrName, "server %s", quote([]byte(s.Name)))
		case seen[s.Name]:
			return refuse(ErrInvalid, "server %s twice", quote([]byte(s.Name)))
		case !s.InHead && !s.InNext:
			return refuse(ErrInvalid, "server %s is in neither policy", quote([]byte(s.Name)))
		case s.Head != nil && !s.InHead, s.Next != nil && !s.InNext:
			return refuse(ErrInvalid, "server %s has a document of a policy that does not hold it", quote([]byte(s.Name)))
		}
		for _, g := range []*Grants{s.Head, s.Next} {
			if g != nil && (g.Tenant != in.Change.Tenant || g.Server != s.Name) {
				return refuse(ErrScope, "a document for server %s of tenant %s, held as server %s", quote([]byte(g.Server)), quote([]byte(g.Tenant)), quote([]byte(s.Name)))
			}
		}
		seen[s.Name] = true
	}
	return nil
}
