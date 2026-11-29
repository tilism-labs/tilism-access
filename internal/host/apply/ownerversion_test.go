package apply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (r *rig) ownerDoc(version uint64, previous string, delegate ssh.PublicKey, names ...string) verify.Signed {
	r.t.Helper()
	d := bundle.Delegation{Keys: bundle.NewList(line(delegate)), Quorum: 1, Expires: 2_000_000_000,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("policy"), Accounts: bundle.NewList("deploy")}}
	ents, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "ci", Value: d})
	must(r.t, err)
	return r.doc(version, previous, func(g *bundle.Grants) { g.Delegations = ents }, names...)
}

func (r *rig) delegatedDoc(version uint64, previous string, delegate ssh.Signer) verify.Signed {
	r.t.Helper()
	in := r.ownerDoc(version, previous, delegate.PublicKey(), "ops", "dev")
	sig, err := sshsig.Sign(delegate, bundle.NamespaceGrantsDelegated, in.Raw)
	must(r.t, err)
	in.Sigs = [][]byte{sig}
	return in
}

func (r *rig) recordDelegated(in verify.Signed, delegate ssh.PublicKey, ownerVersion uint64) {
	r.t.Helper()
	ctx := r.t.Context()
	verified, err := r.verifier.VerifyAll(ctx, []ssh.PublicKey{delegate}, bundle.NamespaceGrantsDelegated, in.Raw, in.Sigs, 1)
	must(r.t, err)
	doc, err := bundle.Parse(verified)
	must(r.t, err)
	st := r.store()
	unlock, err := st.Lock(ctx)
	must(r.t, err)
	must(r.t, st.RecordApplied(ctx, in, doc, bundle.Step{OwnerVersion: ownerVersion}))
	must(r.t, unlock())
}

func (r *rig) ownerVersion() uint64 {
	r.t.Helper()
	cur, ok, err := r.store().AppliedCurrent(r.t.Context())
	if err != nil || !ok {
		r.t.Fatalf("the applied document: %v, there is one: %v", err, ok)
	}
	return cur.OwnerVersion
}

func TestAHostTakesASecondDelegatedDocumentInARow(t *testing.T) {
	r := newRig(t)
	r.enrol()
	delegate := signer(t, "delegate")
	first := r.ownerDoc(1, "", delegate.PublicKey(), "ops", "dev")
	second := r.delegatedDoc(2, hash(first), delegate)
	third := r.delegatedDoc(3, hash(second), delegate)
	for _, in := range []verify.Signed{first, second, third} {
		out, _, err := r.apply(Options{}, in)
		must(t, err)
		if !out.Applied {
			t.Fatalf("the document %s: %+v; want it applied", hash(in), out.Verdict)
		}
	}
	if got := r.ownerVersion(); r.appliedHash() != hash(third) || got != 1 {
		t.Errorf("applied %s with owner version %d; want the third document and the owner version of the first, 1", r.appliedHash(), got)
	}
}

func TestAHostRefusesADelegatedDocument65AboveTheLastOwnerDocument(t *testing.T) {
	for _, c := range []struct {
		name    string
		applied uint64
		want    error
	}{
		{"the 64th delegated document of a run", 64, nil},
		{"the 65th delegated document of a run", 65, bundle.ErrStep},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			delegate := signer(t, "delegate")
			first := r.ownerDoc(1, "", delegate.PublicKey(), "ops", "dev")
			_, _, err := r.apply(Options{}, first)
			must(t, err)
			head := r.delegatedDoc(c.applied, hash(first), delegate)
			r.recordDelegated(head, delegate.PublicKey(), 1)
			next := r.delegatedDoc(c.applied+1, hash(head), delegate)
			out, _, err := r.apply(Options{}, next)
			must(t, err)
			if out.Applied != (c.want == nil) || !errors.Is(out.Verdict.Reason, c.want) {
				t.Errorf("the document at version %d: applied %v, reason %v; want applied %v and %v", c.applied+1, out.Applied, out.Verdict.Reason, c.want == nil, c.want)
			}
		})
	}
}

func TestARevertBringsBackTheOwnerVersionOfTheConfirmedDocument(t *testing.T) {
	r := newRig(t)
	r.enrol()
	delegate := signer(t, "delegate")
	first := r.ownerDoc(1, "", delegate.PublicKey(), "ops", "dev")
	confirmed := r.delegatedDoc(2, hash(first), delegate)
	undone := r.ownerDoc(3, hash(confirmed), delegate.PublicKey(), "ops", "dev", "qa")
	for _, in := range []verify.Signed{first, confirmed} {
		_, _, err := r.apply(Options{}, in)
		must(t, err)
	}
	r.reload = errSshd
	_, _, err := r.apply(Options{}, undone)
	must(t, err)
	_, err = r.oneShot(func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err })
	must(t, err)
	r.reload = nil
	if got := r.ownerVersion(); r.appliedHash() != hash(confirmed) || got != 1 {
		t.Fatalf("after the revert: applied %s with owner version %d; want the delegated document and the owner version 1", r.appliedHash(), got)
	}
	next := r.delegatedDoc(3, hash(confirmed), delegate)
	if out, _, err := r.apply(Options{}, next); err != nil || !out.Applied {
		t.Errorf("a delegated document after the revert: %v, %+v; want it applied", err, out.Verdict)
	}
}

// A state file of a build that kept no owner version is refused by name, and not given the version of its document, which is
// right only for an owner document and would let a run of delegated documents past its cap.
func TestAStateWithNoOwnerVersionIsRefusedByName(t *testing.T) {
	for _, c := range []struct {
		name      string
		delegated bool
		from, to  string
	}{
		{"an owner document with none", false, `"owner_version":"1",`, ``},
		{"an owner document with another version", false, `"owner_version":"1"`, `"owner_version":"2"`},
		{"a delegated document with its own version", true, `"owner_version":"1"`, `"owner_version":"2"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			delegate := signer(t, "delegate")
			held := r.ownerDoc(1, "", delegate.PublicKey(), "ops", "dev")
			_, _, err := r.apply(Options{}, held)
			must(t, err)
			if c.delegated {
				held = r.delegatedDoc(2, hash(held), delegate)
				_, _, err = r.apply(Options{}, held)
				must(t, err)
			}
			path := filepath.Join(r.stateDir, "applied.json")
			b, err := os.ReadFile(path) //nolint:gosec // G304: the rig's own state directory
			must(t, err)
			if !strings.Contains(string(b), c.from) {
				t.Fatalf("applied.json has no %s to edit", c.from)
			}
			must(t, os.WriteFile(path, []byte(strings.Replace(string(b), c.from, c.to, 1)), 0o600)) //nolint:gosec // G703: the rig's own state directory
			_, _, err = r.apply(Options{}, r.delegatedDoc(3, hash(held), delegate))
			if !errors.Is(err, verify.ErrOwnerVersion) || !errors.Is(err, state.ErrDamaged) {
				t.Errorf("the run after the edit: %v; want ErrOwnerVersion in ErrDamaged", err)
			}
		})
	}
}
