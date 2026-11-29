package state

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func delegateKeys(t *testing.T, n, pending int) delegatekey.Set {
	t.Helper()
	chip := tpmtest.New()
	var s delegatekey.Set
	for range n {
		var err error
		if s, _, _, err = delegatekey.Ensure(t.Context(), chip, delegatekey.Set{Keys: s.Keys}, now); err != nil {
			t.Fatal(err)
		}
	}
	s.Pending = s.Keys[pending].Pub
	return s
}

func delegatingTo(t *testing.T, g bundle.Grants, set delegatekey.Set, idx []int) bundle.Grants {
	t.Helper()
	if len(idx) == 0 {
		return g
	}
	keys := make([]string, len(idx))
	for i, k := range idx {
		keys[i] = set.Keys[k].Pub
	}
	d := bundle.Delegation{Keys: bundle.NewList(keys...), Quorum: 1, Expires: 2_000_000_000,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList("s1"), Kinds: bundle.NewList("cert")}}
	ents, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "ci", Value: d})
	if err != nil {
		t.Fatal(err)
	}
	g.Delegations = ents
	return g
}

func (e *env) keysHeld(set delegatekey.Set, applied, confirmed, staged []int) {
	e.t.Helper()
	ctx := e.t.Context()
	e.must(e.store.SetDelegateKeys(ctx, set))
	if applied == nil {
		return
	}
	e.must(e.store.SetEnrolment(ctx, e.enrolment()))
	first := applied
	if confirmed != nil {
		first = confirmed
	}
	in, doc := e.signed(delegatingTo(e.t, e.grants(1, "", 1), set, first), e.a)
	e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{}))
	if confirmed != nil {
		e.must(e.store.KeepConfirmed(ctx, doc.Hash()))
		in, doc = e.signed(delegatingTo(e.t, e.grants(2, doc.Hash(), 1), set, applied), e.a)
		e.must(e.store.RecordApplied(ctx, in, doc, bundle.Step{}))
	}
	if staged != nil {
		next, nextDoc := e.signed(delegatingTo(e.t, e.grants(3, doc.Hash(), 1), set, staged), e.a)
		e.must(e.store.Stage(ctx, verify.Applying{Signed: next, Doc: nextDoc, Generation: "apply-3"}))
	}
}

func TestPruneKeepsTheKeysThatADocumentNamesOrThatWait(t *testing.T) {
	for _, c := range []struct {
		name                       string
		keys, pending              int
		applied, confirmed, staged []int
		want                       []int
	}{
		{"a confirmed key survives while a change waits", 2, 1, []int{1}, []int{0}, nil, []int{0, 1}},
		{"a key that no document names goes", 3, 2, []int{1}, nil, nil, []int{1, 2}},
		{"a key that both documents name stays", 3, 2, []int{0}, []int{0}, nil, []int{0, 2}},
		{"a document with no delegation", 2, 0, []int{}, []int{}, nil, []int{0}},
		{"the only key, pending, while a change waits", 1, 0, []int{}, []int{}, nil, []int{0}},
		{"2 keys with no change that waits: the unnamed one goes", 2, 1, []int{1}, nil, nil, []int{1}},
		{"a key that only the staged document names stays", 2, 1, []int{1}, nil, []int{0}, []int{0, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			set := delegateKeys(t, c.keys, c.pending)
			e.keysHeld(set, c.applied, c.confirmed, c.staged)
			e.run.Reset()
			gone, err := e.store.PruneDelegateKeys(t.Context())
			e.must(err)
			got, _, err := e.store.DelegateKeys(t.Context())
			e.must(err)
			var want, wantGone []string
			for i, k := range set.Keys {
				if slices.Contains(c.want, i) {
					want = append(want, k.Pub)
				} else {
					wantGone = append(wantGone, delegatekey.Fingerprint(k.Pub))
				}
			}
			wrote := strings.Count(e.run.Log(), "write "+e.path(delegateKeysName))
			if wantWrites := min(1, c.keys-len(c.want)); !slices.Equal(got.Pubs(), want) || got.Pending != set.Pending || wrote != wantWrites {
				t.Errorf("after the prune the host holds %d keys, with its pending key kept: %v, after %d writes; want the keys at %v of %d after %d",
					len(got.Keys), got.Pending == set.Pending, wrote, c.want, c.keys, wantWrites)
			}
			if !slices.Equal(gone, wantGone) {
				t.Errorf("the prune says that %v went, want %v", gone, wantGone)
			}
		})
	}
}

func TestPruneKeepsEveryKeyWhenItCannotReadWhatNamesThem(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage func(e *env)
	}{
		{"an applied.json that does not verify", func(e *env) { e.write(appliedName, []byte("not a document")) }},
		{"a confirmed.json that does not verify", func(e *env) { e.write(ConfirmedName, []byte("not a document")) }},
		{"a delegate-keys.json that is not a key set", func(e *env) { e.write(delegateKeysName, []byte("not a key set")) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			set := delegateKeys(t, 3, 2)
			e.keysHeld(set, []int{1}, []int{0}, nil)
			c.damage(e)
			before := e.read(delegateKeysName)
			if _, err := e.store.PruneDelegateKeys(t.Context()); !errors.Is(err, ErrDamaged) {
				t.Errorf("PruneDelegateKeys = %v, want ErrDamaged", err)
			}
			if after := e.read(delegateKeysName); !bytes.Equal(after, before) {
				t.Errorf("delegate-keys.json changed from %d to %d bytes, want it as it was", len(before), len(after))
			}
		})
	}
}

func TestAFailedPruneNamesTheKeysItMayHaveDestroyed(t *testing.T) {
	e := newEnv(t)
	set := delegateKeys(t, 2, 1)
	e.keysHeld(set, []int{1}, nil, nil)
	e.store.run = &faultRunner{Runner: e.run, failAt: 1}
	gone, err := e.store.PruneDelegateKeys(t.Context())
	if want := []string{delegatekey.Fingerprint(set.Keys[0].Pub)}; !errors.Is(err, errBoom) || !slices.Equal(gone, want) {
		t.Errorf("PruneDelegateKeys = %v, %v; want the error of the write and the fingerprints %v", gone, err, want)
	}
}

func TestNamingDelegateKeysRefusesADocumentThatIsNoGrantsDocument(t *testing.T) {
	e := newEnv(t)
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: testTenant, Role: "owner", Scope: "server:s1", TS: 1, Add: bundle.NewList(bundle.Target{Key: e.b.line})})
	e.must(err)
	sig, err := sshsig.Sign(e.a.signer, bundle.NamespaceRevokeOwner, raw)
	e.must(err)
	v, err := e.verifier.VerifyAll(t.Context(), []ssh.PublicKey{e.a.pub()}, bundle.NamespaceRevokeOwner, raw, [][]byte{sig}, 1)
	e.must(err)
	doc, err := bundle.Parse(v)
	e.must(err)
	if _, err := grantsOf(doc, appliedName); !errors.Is(err, ErrDamaged) {
		t.Errorf("grantsOf a revocation record = %v, want ErrDamaged", err)
	}
	_, applied := e.doc(1, e.a)
	if g, err := grantsOf(applied, appliedName); err != nil || g.Version != 1 {
		t.Errorf("grantsOf a grants document = version %d, %v; want version 1 and no error", g.Version, err)
	}
}
