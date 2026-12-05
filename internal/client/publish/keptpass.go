package publish

import (
	"context"
	"fmt"
	"iter"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// tenantPass holds the tenant-wide passes that 1 command reads. before is the IDs that the kept set held when the command began,
// the only ones its passes can lack, and is nil, so that no pass judges anything, when the kept set could not be read.
type tenantPass struct {
	before map[string]bool
	runs   []*listRun
}

type listRun struct {
	listed   []*commonv1.Entry
	complete bool
}

func newTenantPass(owner string) *tenantPass {
	t := &tenantPass{}
	if set, err := kept.Load(owner); err == nil {
		t.before = map[string]bool{}
		for _, r := range set.All() {
			t.before[r.ID] = true
		}
	}
	return t
}

// pages is [recordPages] of the tenant's whole list, read as 1 pass of t. The pass is complete only when the caller read every
// page and no page was refused, so a caller that stops early judges nothing.
func (t *tenantPass) pages(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, maxRecords int) iter.Seq2[[]*commonv1.Entry, error] {
	return func(yield func([]*commonv1.Entry, error) bool) {
		run := &listRun{}
		t.runs = append(t.runs, run)
		for page, err := range recordPages(ctx, service, tenant, read, "", maxRecords) {
			if err == nil {
				run.listed = append(run.listed, page...)
			}
			if !yield(page, err) || err != nil {
				return
			}
		}
		run.complete = true
	}
}

// entries is [pageEntries] over the pages of a pass of t, so that an entry that [sameNamespace] refuses ends the pass before it
// completes.
func (t *tenantPass) entries(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, maxRecords int) iter.Seq2[*commonv1.Entry, error] {
	return pageEntries(t.pages(ctx, service, tenant, read, maxRecords))
}

// keepSeen never fails the command when its feed fails, because the next pass or status run feeds the set again. Every command
// that reads the tenant's whole list holds the owner lock, so this is the only read and write of the file while it runs.
func (p Publisher) keepSeen(ctx context.Context, owner, tenant string, v sigdoc.Verifier, head policydoc.Doc, seen *tenantPass) {
	if err := feedKept(ctx, owner, tenant, v, head, seen); err != nil {
		say(p.Admin.Err, "this device could not add the records that the coordination service listed to the ones that tilism status checks each server by: %v\n", err)
	}
}

func (r revocation) keepSeen(ctx context.Context, seen *tenantPass) {
	r.p.keepSeen(ctx, r.owner, r.s.Tenant, r.verifier, r.head.Doc(), seen)
}

// feedKept takes each listed entry through [keptIntake.take] and notes the kept records that each complete pass lacked. A
// signature check that does not run to a verdict ends the feed, because a pass whose copies were not all checked does not say
// what it lacked.
func feedKept(ctx context.Context, owner, tenant string, v sigdoc.Verifier, head policydoc.Doc, seen *tenantPass) error {
	set, err := kept.Load(owner)
	if err != nil {
		return err
	}
	grants, err := policy.HeadGrants(head)
	if err != nil {
		return err
	}
	store, err := hosts.Load(owner)
	if err != nil {
		return err
	}
	s, err := keys.Load(owner)
	if err != nil {
		return err
	}
	in := newKeptIntake(set, v, tenant, serversOf(grants), headKeys{head}, reportKeysOf(keyDocsOf(store, s.HostKeyDocs)))
	role := func(ns string) []ssh.PublicKey {
		keys, _ := policydoc.RecordKeys(head, ns)
		return keys
	}
	ranErr := in.feed(ctx, seen, role)
	in.bound(head, grants)
	if in.changed {
		if err := kept.Save(owner, set); err != nil {
			return err
		}
	}
	if ranErr != nil {
		return fmt.Errorf("a signature on a listed record could not be checked: %w", ranErr)
	}
	return nil
}

// feed is the intake of every pass of seen for the servers of the head, and the note of what each complete one lacked of the
// records that the set held before it.
func (in *keptIntake) feed(ctx context.Context, seen *tenantPass, role func(ns string) []ssh.PublicKey) error {
	for _, run := range seen.runs {
		credited := map[string]bool{}
		for _, e := range run.listed {
			id, ok, err := in.take(ctx, e, role, in.servers)
			if err != nil {
				return err
			}
			credited[id] = ok
		}
		if !run.complete || seen.before == nil {
			continue
		}
		before := slices.DeleteFunc(in.set.All(), func(r kept.Record) bool { return !seen.before[r.ID] })
		var lacked []string
		for _, r := range lackedBy(before, credited, role) {
			lacked = append(lacked, r.ID)
		}
		if len(lacked) > 0 {
			in.set.NoteLacked(lacked)
			in.changed = true
		}
	}
	return nil
}

// bound is the bound of the kept set that every intake's keep goes through, so that no pass keeps a record past it. A record
// for no server of head, or that no key of its role in head signed, is not kept ([kept.Set.Retain]), because no host is
// judged by it.
func (in *keptIntake) bound(head policydoc.Doc, grants []policy.HostGrants) {
	if in.set.Retain(serversOf(grants), headKeys{head}) {
		in.changed = true
	}
	for _, g := range grants {
		in.rooms(newHostRun(g.Server, g.Grants, hostreport.AppliedReport{TimeMark: in.mark(g.Server)}))
	}
}

type headKeys struct{ head policydoc.Doc }

func (h headKeys) Signs(namespace, line string) bool {
	k, err := names.KeyLine(line)
	if err != nil {
		return false
	}
	keys, _ := policydoc.RecordKeys(h.head, namespace)
	return slices.ContainsFunc(keys, sameKeyAs(k))
}

func (h headKeys) HasRole(namespace string) bool {
	keys, _ := policydoc.RecordKeys(h.head, namespace)
	return len(keys) > 0
}
