package publish

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type dropWorld struct {
	*revokeWorld
	k, d1a, d2a                      ssh.Signer
	kLine, d1aLine, d1bLine, d2aLine string
	otherTenant                      string
	cosigned                         bool
	lost                             ssh.Signer
}

func (dw *dropWorld) addAdmin(t *testing.T) {
	t.Helper()
	dw.lost = p256Signer(t)
	dw.nextPolicy(t, func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: lineOf(dw.lost.PublicKey()), Label: "lost", Kind: "software"})...)
	}, dw.cosigned)
	dw.follow(t)
}

func (dw *dropWorld) serveHead(t *testing.T) {
	t.Helper()
	all, err := policy.HeadGrants(dw.headDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, hg := range all {
		g := hg.Grants
		g.HostCertKeep = true
		_, raw, err := bundle.NewGrantsDraft(g)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(dw.phone, bundle.NamespaceGrants, raw)
		if err != nil {
			t.Fatal(err)
		}
		sigs := [][]byte{sig}
		if dw.cosigned {
			sigs = append(sigs, dw.sign(t, bundle.NamespaceGrants, raw))
		}
		dw.co.mu.Lock()
		if dw.co.chains == nil {
			dw.co.chains = map[string][]*commonv1.Entry{}
		}
		dw.co.chains[hg.Server] = append(dw.co.chains[hg.Server], &commonv1.Entry{Object: raw, Sigs: sigs})
		dw.co.mu.Unlock()
	}
}

func newDropWorld(t *testing.T) *dropWorld {
	t.Helper()
	dw := newDropWorldAt1(t)
	dw.requireTwo(t)
	return dw
}

func newDropWorldAt1(t *testing.T) *dropWorld {
	t.Helper()
	dw := &dropWorld{revokeWorld: newRevokeWorld(t), otherTenant: "9f1d3c5e-7a2b-4c6d-8e0f-123456789abc"}
	dw.k, dw.kLine = ed25519Signer(t)
	dw.d1a, dw.d1aLine = ed25519Signer(t)
	_, dw.d1bLine = ed25519Signer(t)
	dw.d2a, dw.d2aLine = ed25519Signer(t)
	dw.phonePublishes(t, func(d *policydoc.Doc) {
		other := otherDevice(t, *d)
		other.Key = dw.kLine
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), other)...)
		ci, _ := d.Delegations.Get("ci")
		delegation := func(name string, keys ...string) policydoc.Entry[policydoc.Delegation] {
			v := ci
			v.Keys = policydoc.NewList(keys...)
			return policydoc.Entry[policydoc.Delegation]{Name: name, Value: v}
		}
		var all []policydoc.Entry[policydoc.Delegation]
		for e := range d.Delegations.All() {
			all = append(all, e)
		}
		d.Delegations = entries(t, append(all, delegation("d1", dw.d1aLine, dw.d1bLine), delegation("d2", dw.d2aLine))...)
	})
	dw.follow(t)
	return dw
}

func (dw *dropWorld) requireTwo(t *testing.T) {
	t.Helper()
	dw.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
	dw.cosigned = true
	dw.follow(t)
	if got := dw.headDoc(t).AdminThreshold; got != 2 {
		t.Fatalf("the head's admin_threshold is %d, want 2", got)
	}
}

func (dw *dropWorld) drop(t *testing.T) {
	t.Helper()
	dw.nextPolicy(t, func(d *policydoc.Doc) {
		if dw.lost != nil {
			d.AdminKeys = policydoc.NewList(slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Key == lineOf(dw.lost.PublicKey()) })...)
		}
		var reads []policydoc.ReadKey
		for _, r := range readKeysSlice(*d) {
			if r.Key != dw.kLine {
				reads = append(reads, r)
			}
		}
		d.ReadKeys = policydoc.NewList(reads...)
		d1, _ := d.Delegations.Get("d1")
		d1.Keys = policydoc.NewList(dw.d1bLine)
		var all []policydoc.Entry[policydoc.Delegation]
		for e := range d.Delegations.All() {
			if e.Name == "d1" {
				e.Value = d1
			}
			all = append(all, e)
		}
		d.Delegations = entries(t, all...)
	}, dw.cosigned)
}

func (dw *dropWorld) follow(t *testing.T) {
	t.Helper()
	if err := dw.tryFollow(t); err != nil {
		t.Fatal(err)
	}
}

func (w *world) tryFollow(t *testing.T) error {
	t.Helper()
	s := w.state(t)
	read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = w.publisher().FollowHead(t.Context(), w.paths, w.co.service, &s, read.Read)
	return err
}

func (dw *dropWorld) record(t *testing.T, role, tenantID string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	return dw.recordOf(t, role, names.ScopeTenant, bundle.Target{Key: keyLineOf(t)}, tenantID, signers...)
}

func (dw *dropWorld) recordOf(t *testing.T, role, scope string, entry bundle.Target, tenantID string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	kind, ns := bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent
	if role != "agent" {
		kind, ns = bundle.KindRevokeDelegated, bundle.NamespaceRevokeDelegated
	}
	e := dw.signedBy(t, kind, ns, bundle.Revocation{Tenant: cmpTenant(tenantID), Role: role, Scope: scope, TS: uint64(len(dw.co.listed) + 1), Add: bundle.NewList(entry)}, signers...)
	dw.co.listed = append(dw.co.listed, e)
	return e
}

func cmpTenant(id string) string {
	if id == "" {
		return tenant
	}
	return id
}

func (dw *dropWorld) signedBy(t *testing.T, kind bundle.Kind, namespace string, rev bundle.Revocation, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	_, msg, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: msg}
	for _, s := range signers {
		sig, err := sshsig.Sign(s, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		e.Sigs = append(e.Sigs, sig)
	}
	return e
}

func (dw *dropWorld) retire(t *testing.T, answers string, change ...func(*Publisher)) error {
	t.Helper()
	p := dw.reviewer(answers, change)
	return p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		_, err := p.reviewDrops(t.Context(), paths, s, reviewInput{})
		return err
	})
}

func (dw *dropWorld) reviewJSON(t *testing.T, answer ReviewAnswer, change ...func(*Publisher)) (*ReviewDoc, error) {
	t.Helper()
	return dw.reviewer("", change).Review(t.Context(), &answer)
}

func (dw *dropWorld) endOfPublish(t *testing.T, answers string, approved map[string]bool, change ...func(*Publisher)) {
	t.Helper()
	p := dw.reviewer(answers, change)
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		p.retireDropped(t.Context(), paths, s, approved)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (dw *dropWorld) reviewer(answers string, change []func(*Publisher)) Publisher {
	dw.admin.In = strings.NewReader(answers)
	p := dw.publisher()
	for _, c := range change {
		c(&p)
	}
	return p
}

func (dw *dropWorld) waits(t *testing.T) bool {
	t.Helper()
	p := dw.publisher()
	var waiting bool
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		waiting, err = p.reviewWaiting(t.Context(), paths, s)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return waiting
}

func (dw *dropWorld) owed(t *testing.T) owedRetires {
	t.Helper()
	f, err := loadOwed(dw.paths.Owner, maxOwedFile)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (dw *dropWorld) retiredIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	for i := range dw.co.posted {
		for _, id := range dw.postedRevocation(t, i, bundle.KindRevokeOwner).Retire.All() {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func idsOf(entries ...*commonv1.Entry) []string {
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, bundle.RecordID(e.GetObject()))
	}
	slices.Sort(ids)
	return ids
}

func (dw *dropWorld) store() { dw.co.listed = append(dw.co.listed, dw.co.posted...) }

var serviceDown = func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	return nil, errors.New("the service is down")
}

func (dw *dropWorld) keptBy(t *testing.T, scope, retiredOn string) *commonv1.Entry {
	t.Helper()
	entry := bundle.Target{Key: keyLineOf(t)}
	listed := dw.recordOf(t, "agent", names.ScopeTenant, entry, "", dw.k)
	owner := dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, bundle.Revocation{Tenant: tenant, Role: "owner", Scope: scope, TS: 1, Add: bundle.NewList(entry)}, dw.phone)
	dw.co.listed = append(dw.co.listed, owner)
	if retiredOn != "" {
		dw.co.listed = append(dw.co.listed, dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner,
			bundle.Revocation{Tenant: tenant, Role: "owner", Scope: retiredOn, TS: 2, Retire: bundle.NewList(bundle.RecordID(owner.GetObject()))}, dw.phone))
	}
	return listed
}
