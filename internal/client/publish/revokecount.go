package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var (
	// agentCap is the cap on the agent role's entries in force per server that [bundle.Admit] holds.
	agentCap = bundle.InForceCap("agent")
	// agentRoom is the most agent records that the coordination service stores for a server, since a record holds at least 1
	// entry. The count does not tell the servers apart, because passing it only costs the owner a touch and never blocks a
	// revocation.
	agentRoom, _, _ = bundle.StoredRoom("agent")
	// maxListedBytes is the most of the list's agent entries that this device reads. It counts the agent entries alone, since
	// every other role's room holds as many bytes, so a tenant whose narrowing room is full would pass it with no agent record
	// listed.
	_, _, maxListedBytes = bundle.StoredRoom("agent")
)

const (
	// countLife bounds the count of the agent room, because a count that outlasts a touch is slower than the owner record
	// that it exists to avoid. It also runs as a context timeout on real time, so a call that never answers is cut off at
	// the deadline.
	countLife = 20 * time.Second
)

// agentRoleFull reports whether rec would take the agent role past its cap, as [bundle.Admit] decides it, and an error means
// that the count could not be made. The caller sends an owner record on either, because a cap never blocks a revocation. The
// count runs under its own [countLife] deadline, so [revocation.whyOwnerRecord] can tell a lapsed count from the owner's
// interrupt.
func (r revocation) agentRoleFull(ctx context.Context, rec bundle.Parsed, now time.Time, seen *tenantPass) (bool, error) {
	life := cmp.Or(r.p.countLifeOverride, countLife)
	deadline := now.Add(life)
	ctx, cancel := context.WithTimeout(ctx, life)
	defer cancel()
	held, overflow, err := r.listedAgentRecords(ctx, deadline, seen)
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
func (r revocation) listedAgentRecords(ctx context.Context, deadline time.Time, seen *tenantPass) (held []bundle.Record, overflow bool, err error) {
	entries, overflow, err := r.listedAgentEntries(ctx, deadline, seen)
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
// unverified. The entries of other roles count toward no room and toward none of [maxListedBytes].
func (r revocation) listedAgentEntries(ctx context.Context, deadline time.Time, seen *tenantPass) (agent []*commonv1.Entry, overflow bool, err error) {
	listed := 0
	for page, err := range seen.pages(ctx, r.service, r.s.Tenant, r.read.Read, r.p.listCap()) {
		if err != nil {
			return nil, false, err
		}
		if r.lapsed(ctx, deadline) {
			return nil, false, errCountTooSlow
		}
		for _, e := range page {
			if !agentNamespace(e) {
				continue
			}
			if listed += entryBytes(e); listed > maxListedBytes {
				return nil, false, fmt.Errorf("the agent records listed are longer than %d KiB", maxListedBytes>>10)
			}
			if len(agent) == agentRoom {
				return nil, true, nil
			}
			agent = append(agent, e)
		}
	}
	return agent, false, nil
}

// recordPages is the pages of the tenant's record list, 1 at a time, and the 1 owner of the limits held on the service. Record
// IDs must ascend across the whole list and an empty page may not have a next, which refuses a record listed twice and bounds the
// pages; each error ends the sequence.
//
// A list past maxRecords records or [bundle.MaxHostBytes] bytes is [errListPastHostTotal], which a caller tells apart because a
// flood of records can fill a tenant's list with no coordinator broken.
func recordPages(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, server string, maxRecords int) iter.Seq2[[]*commonv1.Entry, error] {
	return func(yield func([]*commonv1.Entry, error) bool) {
		var after, lastID string
		records, size := 0, 0
		for {
			resp, err := coordinator.ListRecords(ctx, service, tenant, read, server, after)
			if err != nil {
				yield(nil, fmt.Errorf("the records that the coordination service holds could not be listed: %w", err))
				return
			}
			page := resp.GetEntries()
			for _, e := range page {
				id := bundle.RecordID(e.GetObject())
				if id <= lastID {
					err = fmt.Errorf("the coordination service gives the record %s, which is not above the last record before it", id)
					break
				}
				records, size, lastID = records+1, size+entryBytes(e), id
			}
			switch {
			case err != nil:
			case len(page) == 0 && resp.Next != nil:
				err = errors.New("the coordination service gives an empty page that has a next, and a list has an empty page only at its end")
			case records > maxRecords || size > bundle.MaxHostBytes:
				err = fmt.Errorf("%w (%d records or %d KiB)", errListPastHostTotal, maxRecords, bundle.MaxHostBytes>>10)
			}
			if err != nil {
				yield(nil, err)
				return
			}
			if !yield(page, nil) || resp.Next == nil {
				return
			}
			after = resp.GetNext()
		}
	}
}

var errListPastHostTotal = errors.New("the coordination service lists more than a host holds")

func (p Publisher) listCap() int {
	return cmp.Or(p.listCapOverride, bundle.MaxHostRecords)
}

func listedEntries(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, server string, maxRecords int) iter.Seq2[*commonv1.Entry, error] {
	return pageEntries(recordPages(ctx, service, tenant, read, server, maxRecords))
}

// pageEntries is the entries of pages, each held to 1 namespace ([sameNamespace]).
func pageEntries(pages iter.Seq2[[]*commonv1.Entry, error]) iter.Seq2[*commonv1.Entry, error] {
	return func(yield func(*commonv1.Entry, error) bool) {
		for page, err := range pages {
			if err != nil {
				yield(nil, err)
				return
			}
			for _, e := range page {
				if err := sameNamespace(e); err != nil {
					yield(nil, err)
					return
				}
				if !yield(e, nil) {
					return
				}
			}
		}
	}
}

// sameNamespace is an error for an entry whose signatures name more than 1 namespace or one of whose armors does not read,
// which a coordinator never stores. Refusing it keeps a record that a host holds from going unlisted, since a host and
// [namespaceOf] could read different namespaces from it.
func sameNamespace(e *commonv1.Entry) error {
	var first string
	for i, sig := range e.GetSigs() {
		ns, err := sshsig.Namespace(sig)
		if err != nil {
			return fmt.Errorf("the coordination service gives the record %s, whose signature %d does not read, which a coordinator never stores: %w", bundle.RecordID(e.GetObject()), i, err)
		}
		if i == 0 {
			first = ns
		} else if ns != first {
			return fmt.Errorf("the coordination service gives the record %s, whose signatures name more than 1 namespace, which a coordinator never stores", bundle.RecordID(e.GetObject()))
		}
	}
	return nil
}

func entryBytes(e *commonv1.Entry) int {
	n := len(e.GetObject())
	for _, s := range e.GetSigs() {
		n += len(s)
	}
	return n
}

// namespaceOf is the namespace that e's first signature says it is in, read as [sshsig.Namespace] reads it without verifying,
// and false for an entry with no signature or one that does not read. A caller verifies the signatures in that namespace
// before it takes anything from the record.
func namespaceOf(e *commonv1.Entry) (string, bool) {
	if len(e.GetSigs()) == 0 {
		return "", false
	}
	ns, err := sshsig.Namespace(e.GetSigs()[0])
	return ns, err == nil
}

// agentNamespace reports whether e is in the agent namespace by its first signature's own word ([namespaceOf]). The
// verification that follows names the namespace again.
func agentNamespace(e *commonv1.Entry) bool {
	ns, ok := namespaceOf(e)
	return ok && ns == bundle.NamespaceRevokeAgent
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
