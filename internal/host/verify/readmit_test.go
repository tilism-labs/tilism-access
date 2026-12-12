package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/testtier"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestTheWalkForReadmissionHoldsNoRecordItHasPassed(t *testing.T) {
	testtier.Heavy(t)
	const records, bound = 250_000, 8 << 20
	rev := bundle.Revocation{Tenant: testTenant, Role: "delegated:x", Scope: "tenant", TS: 1,
		Add: bundle.NewList(bundle.Target{CA: newKey(t, "fake ca").line, Serial: 1})}
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(yield func(Refusal, error) bool) {
		for i := range records {
			k := Kept{Signed: Signed{Raw: raw}, Namespace: bundle.NamespaceRevokeDelegated, Refused: true, Scope: strings.Repeat("0", 64)}
			if !yield(Refusal{ID: fmt.Sprintf("sha256:%064x", i), Kept: k}, nil) {
				return
			}
		}
	}
	before, n, used := heap(), 0, uint64(0)
	for _, err := range Candidates(bundle.Grants{Tenant: "a1"}, refused) {
		if err != nil {
			t.Fatal(err)
		}
		if n++; n == records {
			used = max(heap(), before) - before
		}
	}
	if n != records || used > bound {
		t.Errorf("the walk gave %d candidates and held %d bytes of heap at the last; want %d and at most %d", n, used, records, bound)
	}
}

type verifyCalls struct {
	sigdoc.Verifier
	sigs    []int
	err     error
	refused ssh.PublicKey
}

func (v *verifyCalls) VerifyAll(ctx context.Context, keys []ssh.PublicKey, ns string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	v.sigs = append(v.sigs, len(armored))
	if v.err != nil {
		return sshsig.Verified{}, v.err
	}
	for _, a := range armored {
		if pk, err := sshsig.Signer(a); err == nil && v.refused != nil && bytes.Equal(pk.Marshal(), v.refused.Marshal()) {
			return sshsig.Verified{}, fmt.Errorf("%w: planted", sshsig.ErrOpenSSHRefused)
		}
	}
	return v.Verifier.VerifyAll(ctx, keys, ns, msg, armored, need)
}

func TestReadmitCountsOnlyTheCarriedSignaturesThatVerifyUnderTheDocument(t *testing.T) {
	x := newFixture(t)
	kx, ky, k2, k3 := newKey(t, "kx"), newKey(t, "ky"), newKey(t, "k2"), newKey(t, "k3")
	raw := x.record(bundle.KindRevokeDelegated, "delegated:x", "tenant", bundle.Target{CA: kx.line, Serial: 7})
	const ns = bundle.NamespaceRevokeDelegated
	var crowd []keyPair
	for i := range sshsig.MaxSignatures - 1 {
		crowd = append(crowd, newKey(t, fmt.Sprint("crowd ", i)))
	}
	for _, tc := range []struct {
		name  string
		xKeys []keyPair
		sigs  [][]byte
		fail  error
		deny  *keyPair
		want  error
		calls []int
		err   error
	}{
		{name: "a good signature by a new key beside one that fails Go's checks", xKeys: []keyPair{k2, k3},
			sigs:  slices.Concat(x.sign(ns, []byte("other bytes"), k2), x.sign(ns, raw, k3)),
			calls: []int{1}},
		{name: "2 signatures by new keys, one that the verifier refuses and one that it accepts", xKeys: []keyPair{k2, k3},
			sigs: x.sign(ns, raw, k2, k3), deny: &k2, calls: []int{1, 1}},
		{name: "15 signatures by keys that no delegation holds, and the stored signer's own, under a document that changes x", xKeys: []keyPair{k2},
			sigs: slices.Concat(x.sign(ns, raw, ky), x.sign(ns, raw, crowd...)),
			want: bundle.ErrQuorum},
		{name: "a check that cannot run on a signature by a new key", xKeys: []keyPair{k2}, sigs: x.sign(ns, raw, k2),
			fail: sshsig.ErrCannotVerify, calls: []int{1}, err: sshsig.ErrCannotVerify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := x.base()
			g.Delegations = delegations(t, delegation("x", append([]keyPair{kx}, tc.xKeys...)...), delegation("y", ky))
			st := &fakeState{applied: ptr(x.applied(x.encode(g)))}
			counter := &verifyCalls{Verifier: x.verifier, err: tc.fail}
			if tc.deny != nil {
				counter.refused = tc.deny.pub()
			}
			held := Held{Stored: bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Signers: []ssh.PublicKey{ky.pub()}, Refused: true,
				Load: func() ([]byte, error) { return raw, nil }}, Sigs: tc.sigs}
			got, err := New(counter, st, nil).Readmit(t.Context(), now, []Held{held})
			if !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("Readmit gave the error %v; want one that wraps %v", err, tc.err)
			}
			if !slices.Equal(counter.sigs, tc.calls) {
				t.Errorf("the verifier was given %v signatures in its calls; want %v", counter.sigs, tc.calls)
			}
			if err == nil && (len(got) != 1 || !errors.Is(got[0], tc.want) || (tc.want == nil) != (got[0] == nil)) {
				t.Errorf("the verdicts are %v; want 1 that wraps %v", got, tc.want)
			}
			if err != nil && got != nil {
				t.Errorf("Readmit gave the verdicts %v with the error; want none", got)
			}
		})
	}
}

func BenchmarkReadmitABatchUnderTheLargestDelegatedDocument(b *testing.B) {
	x := newFixture(b)
	const delegates, perDelegate = 64, 16
	ds := make([]bundle.Entry[bundle.Delegation], delegates)
	var stored keyPair
	for i := range ds {
		keys := make([]keyPair, perDelegate)
		for j := range keys {
			keys[j] = newKey(b, fmt.Sprint("delegate ", i, " key ", j))
		}
		ds[i], stored = delegation(fmt.Sprint("d", i), keys...), keys[0]
	}
	var crowd []keyPair
	for i := range sshsig.MaxSignatures {
		crowd = append(crowd, newKey(b, fmt.Sprint("crowd ", i)))
	}
	const ns = bundle.NamespaceRevokeDelegated
	g := x.base()
	g.Delegations = delegations(b, ds...)
	st := &fakeState{applied: ptr(x.applied(x.encode(g)))}
	batch := make([]Held, ReadmitBatch)
	for i := range batch {
		raw := x.record(bundle.KindRevokeDelegated, "delegated:d0", "tenant", bundle.Target{CA: stored.line, Serial: uint64(i + 1)})
		batch[i] = Held{Stored: bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Signers: []ssh.PublicKey{stored.pub()}, Refused: true,
			Load: func() ([]byte, error) { return raw, nil }}, Sigs: x.sign(ns, raw, crowd...)}
	}
	c := New(x.verifier, st, nil)
	b.ResetTimer()
	for range b.N {
		if _, err := c.Readmit(b.Context(), now, batch); err != nil {
			b.Fatal(err)
		}
	}
}

func delegations(t testing.TB, ds ...bundle.Entry[bundle.Delegation]) bundle.Entries[bundle.Delegation] {
	t.Helper()
	d, err := bundle.NewEntries(ds...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func delegation(name string, keys ...keyPair) bundle.Entry[bundle.Delegation] {
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k.line
	}
	return bundle.Entry[bundle.Delegation]{Name: name, Value: bundle.Delegation{Keys: bundle.NewList(lines...), Quorum: 1, Expires: 1_950_000_000,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList("s1"), Kinds: bundle.NewList("cert"), Accounts: bundle.NewList("deploy")}}}
}

func ptr[T any](v T) *T { return &v }

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
