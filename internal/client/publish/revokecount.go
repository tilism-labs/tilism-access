package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// agentCap is the cap on the agent role's entries in force per server. It copies bundle's unexported capAgent,
	// because bundle exports no cap.
	agentCap = 5_000
	// agentRoom is the most agent records that the coordination service stores for a server, since a record holds at least
	// 1 entry. The count does not tell the servers apart, because passing it only costs the owner a touch and never blocks
	// a revocation.
	agentRoom = 2 * agentCap
	// maxListedBytes is the most that this device reads from the list, counting the entries of every role, since the bound
	// is on this device's work. Each page counts at least 1 byte, so that a service that never ends its list is stopped.
	maxListedBytes = 32 << 20
	// countLife bounds the count of the agent room, because a count that outlasts a touch is slower than the owner record
	// that it exists to avoid. It also runs as a context timeout on real time, so a call that never answers is cut off at
	// the deadline.
	countLife = 20 * time.Second
)

// agentRoleFull reports whether rec would take the agent role past its cap, as [bundle.Admit] decides it, and an error means
// that the count could not be made. The caller sends an owner record on either, because a cap never blocks a revocation. The
// count runs under its own [countLife] deadline, so [revocation.whyOwnerRecord] can tell a lapsed count from the owner's
// interrupt.
func (r revocation) agentRoleFull(ctx context.Context, rec bundle.Parsed, now time.Time) (bool, error) {
	life := cmp.Or(r.p.countLifeOverride, countLife)
	deadline := now.Add(life)
	ctx, cancel := context.WithTimeout(ctx, life)
	defer cancel()
	held, overflow, err := r.listedAgentRecords(ctx, deadline)
	if err != nil || overflow {
		return overflow, err
	}
	grants, err := policy.HeadGrants(r.head.Doc())
	if err != nil {
		return false, err
	}
	for _, g := range grants {
		if r.lapsed(ctx, deadline) {
			return false, errCountTooSlow
		}
		if _, err := bundle.Admit(g.Grants, held, rec, now); errors.Is(err, bundle.ErrCap) {
			return true, nil
		}
	}
	return false, nil
}

var errCountTooSlow = fmt.Errorf("the count took longer than %s", countLife)

// lapsed reports whether the count's time is up, by its context or by the device's clock, which is read between steps.
func (r revocation) lapsed(ctx context.Context, deadline time.Time) bool {
	return ctx.Err() != nil || r.p.Admin.Now().After(deadline)
}

// listedAgentRecords is the listed agent records that count against the agent role's cap. A list past [maxListedBytes] or
// a count past its deadline is an error, so the service can't hold the revocation back by what it lists.
func (r revocation) listedAgentRecords(ctx context.Context, deadline time.Time) (held []bundle.Record, overflow bool, err error) {
	entries, overflow, err := r.listedAgentEntries(ctx, deadline)
	if err != nil || overflow {
		return nil, overflow, err
	}
	for _, e := range entries {
		if r.lapsed(ctx, deadline) {
			return nil, false, errCountTooSlow
		}
		if rec, ok := r.verifiedAgentRecord(ctx, e); ok {
			held = append(held, rec)
		}
	}
	return held, false, nil
}

// listedAgentEntries is the entries of the list that are in the agent namespace by their signature's own word, which is read
// unverified. An entry counts once however often the service lists it, so a replayed record can't fill the cap or cost a
// verification each time.
func (r revocation) listedAgentEntries(ctx context.Context, deadline time.Time) (agent []*commonv1.Entry, overflow bool, err error) {
	var after string
	ids := map[string]bool{}
	for listed := 0; ; {
		resp, err := coordinator.ListRecords(ctx, r.service, r.s.Tenant, r.read.Read, after)
		if err != nil {
			return nil, false, fmt.Errorf("the records that the coordination service holds could not be listed: %w", err)
		}
		if r.lapsed(ctx, deadline) {
			return nil, false, errCountTooSlow
		}
		listed++
		for _, e := range resp.GetEntries() {
			if listed += entryBytes(e); listed > maxListedBytes {
				return nil, false, fmt.Errorf("the list is longer than %d MiB", maxListedBytes>>20)
			}
			if !agentNamespace(e) {
				continue
			}
			id := bundle.RecordID(e.GetObject())
			if ids[id] {
				continue
			}
			ids[id] = true
			if len(ids) > agentRoom {
				return nil, true, nil
			}
			agent = append(agent, e)
		}
		if resp.Next == nil {
			return agent, false, nil
		}
		after = resp.GetNext()
	}
}

func entryBytes(e *commonv1.Entry) int {
	n := len(e.GetObject())
	for _, s := range e.GetSigs() {
		n += len(s)
	}
	return n
}

// agentNamespace reports whether e's first signature is in the agent namespace, read without verifying. The
// verification that follows names the namespace again.
func agentNamespace(e *commonv1.Entry) bool {
	if len(e.GetSigs()) == 0 {
		return false
	}
	ns, err := sshsig.Namespace(e.GetSigs()[0])
	return err == nil && ns == bundle.NamespaceRevokeAgent
}

// verifiedAgentRecord is the admitted agent record that e holds, and false for an entry that the head's keys or the role
// rules refuse, since a host would not hold it against the cap either.
func (r revocation) verifiedAgentRecord(ctx context.Context, e *commonv1.Entry) (bundle.Record, bool) {
	signers, _ := policydoc.RecordKeys(r.head.Doc(), bundle.NamespaceRevokeAgent)
	verified, err := r.verifier.VerifyAll(ctx, signers, bundle.NamespaceRevokeAgent, e.GetObject(), e.GetSigs(), 1)
	if err != nil {
		return bundle.Record{}, false
	}
	parsed, err := bundle.Parse(verified)
	if err != nil {
		return bundle.Record{}, false
	}
	kept, err := policydoc.CheckPolicyRecord(r.head.Doc(), parsed)
	return kept, err == nil
}
