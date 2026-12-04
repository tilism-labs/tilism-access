package publish

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

var errRevokedName = errors.New("a revoked agent's name can't be used again while its revocation lasts, because its certificates would be refused")

// refuseRevokedName refuses the run's name when an ID entry in force under a server's routine CA has it as `id`, because a new
// agent so called would have every routine certificate refused. A list that can't be read and a signature that can't be
// checked are errors, so a failure never reads as a name that nothing revokes.
func (a *Approval) refuseRevokedName(ctx context.Context) error {
	recs, err := a.recordsNaming(ctx)
	if err != nil || len(recs) == 0 {
		return err
	}
	grants, err := policy.HeadGrants(a.head.Doc())
	if err != nil {
		return err
	}
	now := a.p.Admin.Now()
	for _, g := range grants {
		if g.Grants.RoutineCA == "" {
			continue
		}
		ca, err := names.KeyLine(g.Grants.RoutineCA)
		if err != nil {
			return fmt.Errorf("the routine CA of %s does not read: %w", canon.Quote([]byte(g.Server)), err)
		}
		revoked, err := bundle.RevokeFrom(g.Grants, storedSeq(recs), now)
		if err != nil {
			return err
		}
		if slices.Contains(revoked.IDs(), bundle.CertID{CA: bundle.PrintOf(ca), ID: a.name}) {
			return fmt.Errorf("%s was revoked, and %w. Add the agent under another name", canon.ShellWord(a.name), errRevokedName)
		}
	}
	return nil
}

// recordsNaming returns each record that adds an entry whose `id` is the run's name and each owner record that retires one, as
// the head's keys signed it. A record that does not read or that no key of the head's role signed is left out as one that no
// host holds.
func (a *Approval) recordsNaming(ctx context.Context) ([]bundle.Stored, error) {
	var naming, retiring []*commonv1.Entry
	named := map[string]bool{}
	seen := newTenantPass(a.paths.Owner)
	defer a.p.keepSeen(ctx, a.paths.Owner, a.sess.tenant, a.v, a.head.Doc(), seen)
	for page, err := range seen.pages(ctx, a.sess.service, a.sess.tenant, a.sess.read, a.p.listCap()) {
		if err != nil {
			return nil, err
		}
		for _, e := range page {
			ns, rev, ok := listedRevocation(e)
			switch {
			case !ok:
			case listAny(rev.Add, func(t bundle.Target) bool { return t.ID == a.name }):
				naming = append(naming, e)
				named[bundle.RecordID(e.GetObject())] = true
			case ns == bundle.NamespaceRevokeOwner && rev.Retire.Len() > 0:
				retiring = append(retiring, e)
			}
		}
	}
	if len(naming) == 0 {
		return nil, nil
	}
	for _, e := range retiring {
		_, rev, _ := listedRevocation(e)
		if listAny(rev.Retire, func(id string) bool { return named[id] }) {
			naming = append(naming, e)
		}
	}
	var out []bundle.Stored
	for _, e := range naming {
		ns, _ := recordNamespace(e)
		trusted, _ := policydoc.RecordKeys(a.head.Doc(), ns)
		signers, err := verifiedSigners(ctx, a.v, e, ns, trusted)
		if err != nil {
			return nil, fmt.Errorf("a signature on a record of the list could not be checked: %w", err)
		}
		if len(signers) == 0 {
			continue
		}
		raw := e.GetObject()
		out = append(out, bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }})
	}
	return out, nil
}

// listedRevocation is the namespace of e by its signature's own word and the revocation that it holds, read unverified, and
// false for an entry that is no revocation record or does not read.
func listedRevocation(e *commonv1.Entry) (string, bundle.Revocation, bool) {
	ns, ok := recordNamespace(e)
	if !ok {
		return "", bundle.Revocation{}, false
	}
	draft, err := bundle.ParseDraft(recordKinds[ns], e.GetObject())
	if err != nil {
		return "", bundle.Revocation{}, false
	}
	rev, _ := draft.DraftRevocation()
	return ns, rev, true
}
