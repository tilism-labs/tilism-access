package verify

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestGrantsDecideAgainstTheAppliedState(t *testing.T) {
	x := newFixture(t)
	v1 := x.encode(x.base())
	atV1 := func(g *bundle.Grants) { g.Version, g.Previous = 1, "" }
	breakGlass := newKey(t, "break-glass")
	keyed := x.base()
	keyed.BreakGlass, keyed.RecoveryKeys = bundle.NewList(breakGlass.line), bundle.NewList(x.a.line)
	expired := x.base()
	expired.Expires = now.Unix()
	stolen := x.base()
	stolen.AdminKeys, stolen.BreakGlass = bundle.NewList(x.a.line, x.b.line, newKey(t, "stolen").line), bundle.NewList(newKey(t, "removed").line)
	for _, tc := range []struct {
		name    string
		first   bool
		enrolAt uint64
		keyed   bool
		floor   int
		replace bool
		raw     []byte
		by      []keyPair
		want    Outcome
		err     error
	}{
		{name: "the next document signed by an admin key", raw: x.follow(v1, func(*bundle.Grants) {}), by: []keyPair{x.a}, want: Accepted},
		{name: "a key that the applied document does not name", raw: x.follow(v1, func(*bundle.Grants) {}), by: []keyPair{x.f}, want: Deferred, err: sshsig.ErrUntrustedKey},
		{name: "no signature", raw: x.follow(v1, func(*bundle.Grants) {}), want: Refused, err: sshsig.ErrSignatureCount},
		{name: "previous that is not the applied hash", raw: x.follow(v1, func(g *bundle.Grants) { g.Previous = bundle.RecordID(nil) }), by: []keyPair{x.a}, want: Deferred, err: bundle.ErrChain},
		{name: "another document at the applied version", raw: x.follow(v1, func(g *bundle.Grants) { atV1(g); g.Expires++ }), by: []keyPair{x.a}, want: Stale, err: bundle.ErrStale},
		{name: "the applied document again", raw: v1, by: []keyPair{x.a}, want: Replay},
		{name: "a document that a revert or an owner document replaced", replace: true, raw: x.follow(v1, func(*bundle.Grants) {}), by: []keyPair{x.a}, want: Stale, err: bundle.ErrReplaced},
		{name: "1 signature when the floor is 2", floor: 2, raw: x.follow(v1, func(*bundle.Grants) {}), by: []keyPair{x.a}, want: Refused, err: bundle.ErrQuorum},
		{name: "a floor above the admin keys is met by all of them", floor: 5, raw: x.follow(v1, func(*bundle.Grants) {}), by: []keyPair{x.a, x.b}, want: Accepted},
		{name: "a first document with 1 signature and no floor", first: true, raw: v1, by: []keyPair{x.a}, want: Accepted},
		{name: "a first document with 1 signature when the floor is 2", first: true, floor: 2, raw: v1, by: []keyPair{x.a}, want: Refused, err: bundle.ErrQuorum},
		{name: "a first document when the floor is above the admin keys", first: true, floor: 5, raw: v1, by: []keyPair{x.a, x.b}, want: Accepted},
		{name: "a first document below the version that the host enrolled at", first: true, enrolAt: 2, raw: v1, by: []keyPair{x.a}, want: Refused, err: bundle.ErrStale},
		{name: "a first document that the host withdrew", first: true, replace: true, raw: v1, by: []keyPair{x.a}, want: Stale, err: bundle.ErrReplaced},
		{name: "a first document that names the break-glass and recovery keys of the enrolment", first: true, keyed: true, raw: x.encode(keyed), by: []keyPair{x.a}, want: Accepted},
		{name: "a first document that expired by the host's time mark", first: true, raw: x.encode(expired), by: []keyPair{x.a}, want: Refused, err: bundle.ErrStale},
		{name: "an old first document that names a stolen admin key and a removed break-glass key", first: true, raw: x.encode(stolen), by: []keyPair{x.a, x.b}, want: Refused, err: bundle.ErrScope},
		{name: "a document over the cap", raw: make([]byte, 4<<20+1), want: Refused, err: bundle.ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeState{enrol: x.enrolment(), floor: tc.floor}
			st.enrol.Version = tc.enrolAt
			if tc.keyed {
				st.enrol.BreakGlass, st.enrol.RecoveryKeys = []ssh.PublicKey{breakGlass.pub()}, []ssh.PublicKey{x.a.pub()}
			}
			if tc.replace {
				st.replaced = []string{bundle.RecordID(tc.raw)}
			}
			if !tc.first {
				p := x.applied(v1)
				st.applied = &p
			}
			got, err := New(x.verifier, st, nil).Grants(t.Context(), tc.raw, x.sign(bundle.NamespaceGrants, tc.raw, tc.by...), now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Outcome != tc.want || !errors.Is(got.Reason, tc.err) {
				t.Fatalf("outcome %v, reason %v; want %v, %v", got.Outcome, got.Reason, tc.want, tc.err)
			}
			if tc.want == Accepted && got.Doc.Hash() != bundle.RecordID(tc.raw) {
				t.Errorf("the accepted document is not the one that was checked")
			}
		})
	}
}

type failingVerifier struct{}

func (failingVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, errors.Join(sshsig.ErrCannotVerify, errors.New("exec: ssh-keygen: not found"))
}

func TestAVerifierThatCannotRunGivesAnErrorAndNeverAVerdict(t *testing.T) {
	x := newFixture(t)
	v1 := x.encode(x.base())
	p := x.applied(v1)
	c := New(failingVerifier{}, &fakeState{applied: &p}, nil)
	next := x.follow(v1, func(*bundle.Grants) {})
	rec := x.record(bundle.KindRevokeOwner, "owner", "tenant", bundle.Target{Key: x.f.line})
	for _, tc := range []struct {
		name string
		run  func() (verdict bool, err error)
	}{
		{"a grants document", func() (bool, error) {
			got, err := c.Grants(t.Context(), next, x.sign(bundle.NamespaceGrants, next, x.a), now)
			return got.Outcome != 0, err
		}},
		{"a round of records", func() (bool, error) {
			got, err := c.Records(t.Context(), []Signed{{rec, x.sign(bundle.NamespaceRevokeOwner, rec, x.a)}}, now, time.Time{})
			return len(got) > 0, err
		}},
		{"a sync proof", func() (bool, error) {
			_, err := c.SyncProof(t.Context(), []byte("{}"), []byte("sig"), Expect{})
			return false, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict, err := tc.run()
			if !errors.Is(err, sshsig.ErrCannotVerify) || errors.Is(err, ErrNotSync) || verdict {
				t.Fatalf("verdict %v and error %v; want no verdict and an error that wraps ErrCannotVerify and not ErrNotSync", verdict, err)
			}
		})
	}
}

func TestARecordOrAProofBeforeAnyDocumentAppliedWaits(t *testing.T) {
	x := newFixture(t)
	c := New(x.verifier, &fakeState{}, nil)
	rec := x.record(bundle.KindRevokeOwner, "owner", "tenant", bundle.Target{Key: x.f.line})
	got, err := c.Records(t.Context(), []Signed{{rec, x.sign(bundle.NamespaceRevokeOwner, rec, x.a)}}, now, time.Time{})
	if err != nil || got[0].Outcome != Deferred || !errors.Is(got[0].Reason, ErrNoApplied) || got[0].Kept {
		t.Errorf("record: %+v, %v; want Deferred with ErrNoApplied, not kept", got, err)
	}
	if _, err := c.SyncProof(t.Context(), []byte("{}"), []byte("sig"), Expect{}); !errors.Is(err, ErrNoApplied) {
		t.Errorf("sync proof: error %v, want ErrNoApplied", err)
	}
}

func TestRecordsAreAdmittedUnderTheRoleThatSignedThem(t *testing.T) {
	x := newFixture(t)
	p := x.applied(x.encode(x.base()))
	key, adminCert := bundle.Target{Key: x.f.line}, bundle.Target{CA: x.a.line, Serial: 9, NotAfter: now.Unix() + 3600}
	cert := bundle.Target{CA: x.r.line, Serial: 7, NotAfter: now.Unix() + 3600}
	ownerKey := x.record(bundle.KindRevokeOwner, "owner", "tenant", key)
	ownerAdmin := x.record(bundle.KindRevokeOwner, "owner", "tenant", adminCert)
	held := bundle.Stored{
		ID: bundle.RecordID(ownerKey), Namespace: bundle.NamespaceRevokeOwner, Signers: []ssh.PublicKey{x.a.pub()},
		Load: func() ([]byte, error) { return ownerKey, nil },
	}
	const owner, narrowing = bundle.NamespaceRevokeOwner, bundle.NamespaceRevokeNarrowing
	wrong := x.sign(owner, []byte("other bytes"), x.a)
	var others []keyPair
	for i := range sshsig.MaxSignatures {
		others = append(others, newKey(t, "other "+strconv.Itoa(i)))
	}
	for _, tc := range []struct {
		name        string
		raw         []byte
		ns          string
		by          []keyPair
		sigs        [][]byte
		floor       int
		stored      []bundle.Stored
		want        Outcome
		err         error
		kept        bool
		unsupported bool
	}{
		{name: "an owner record that revokes a key", raw: ownerKey, ns: owner, by: []keyPair{x.a}, want: Accepted, kept: true},
		{name: "a narrowing record that revokes a certificate of the routine CA", raw: x.record(bundle.KindRevokeNarrowing, "narrowing", "tenant", cert), ns: narrowing, by: []keyPair{x.n}, want: Accepted, kept: true},
		{name: "a narrowing record that revokes a key, which is outside its scope", raw: x.record(bundle.KindRevokeNarrowing, "narrowing", "tenant", key), ns: narrowing, by: []keyPair{x.n}, want: Refused, err: bundle.ErrScope, kept: true},
		{name: "a record that the host holds in a copy that is no worse", raw: ownerKey, ns: owner, by: []keyPair{x.a}, stored: []bundle.Stored{held}, want: Stale},
		{name: "a record over the cap", raw: make([]byte, 64<<10+1), ns: owner, want: Refused, err: bundle.ErrLimit},
		{name: "a record with 17 signatures, over the 16 that a host reads", raw: ownerKey, ns: owner, sigs: append(slices.Clone(wrong), x.sign(owner, ownerKey, others...)...), want: Refused, err: sshsig.ErrSignatureCount},
		{name: "a record with 2 signatures by 1 key", raw: ownerKey, ns: owner, sigs: append(slices.Clone(wrong), x.sign(owner, ownerKey, x.a)...), want: Refused, err: sshsig.ErrDuplicateSigner},
		{name: "a record signed by a key of no role", raw: ownerKey, ns: owner, by: []keyPair{x.f}, want: Refused, err: sshsig.ErrUntrustedKey},
		{name: "a record for another server", raw: x.record(bundle.KindRevokeOwner, "owner", "server:s2", key), ns: owner, by: []keyPair{x.a}, want: Refused, err: bundle.ErrScope},
		{name: "a record whose signatures verify and whose bytes do not parse", raw: []byte("not a record"), ns: owner, by: []keyPair{x.a}, want: Refused, err: bundle.ErrFieldType, kept: true},
		{name: "a certificate of an admin CA revoked with 1 signature when the floor is 2", raw: ownerAdmin, ns: owner, by: []keyPair{x.a}, floor: 2, want: Accepted, kept: true, unsupported: true},
		{name: "a certificate of an admin CA revoked by all the admin keys when the floor is above them", raw: ownerAdmin, ns: owner, by: []keyPair{x.a, x.b}, floor: 5, want: Accepted, kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeState{applied: &p, records: tc.stored, floor: tc.floor}
			sigs := tc.sigs
			if sigs == nil {
				sigs = x.sign(tc.ns, tc.raw, tc.by...)
			}
			got, err := New(x.verifier, st, nil).Records(t.Context(), []Signed{{tc.raw, sigs}}, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			v := got[0]
			if v.Outcome != tc.want || !errors.Is(v.Reason, tc.err) || v.Kept != tc.kept {
				t.Fatalf("outcome %v, reason %v, kept %v; want %v, %v, %v", v.Outcome, v.Reason, v.Kept, tc.want, tc.err, tc.kept)
			}
			if tc.kept && (v.Namespace != tc.ns || len(v.Signers) != len(tc.by)) {
				t.Errorf("kept with namespace %q and %d signers, want %q and %d", v.Namespace, len(v.Signers), tc.ns, len(tc.by))
			}
			if !tc.kept && (v.Namespace != "" || v.Signers != nil) {
				t.Errorf("a record that is not kept carries a namespace %q and %d signers", v.Namespace, len(v.Signers))
			}
			if tc.want == Accepted && v.Record.Refused() != tc.unsupported {
				t.Errorf("record unsupported %v, want %v", v.Record.Refused(), tc.unsupported)
			}
		})
	}
}

func TestARoundOfRecordsIsAdmittedOnceAndKeepsOneCopyOfARecord(t *testing.T) {
	x := newFixture(t)
	p := x.applied(x.encode(x.base()))
	st := &fakeState{applied: &p}
	ownerKey := x.record(bundle.KindRevokeOwner, "owner", "tenant", bundle.Target{Key: x.f.line})
	narrowCert := x.record(bundle.KindRevokeNarrowing, "narrowing", "tenant", bundle.Target{CA: x.r.line, Serial: 7, NotAfter: now.Unix() + 3600})
	round := []Signed{
		{ownerKey, x.sign(bundle.NamespaceRevokeOwner, ownerKey, x.a)},
		{narrowCert, x.sign(bundle.NamespaceRevokeNarrowing, narrowCert, x.n)},
		{ownerKey, x.sign(bundle.NamespaceRevokeOwner, ownerKey, x.a, x.b)},
	}
	got, err := New(x.verifier, st, nil).Records(t.Context(), round, now, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if st.recordsCalls != 1 {
		t.Errorf("the round called State.Records %d times, want 1", st.recordsCalls)
	}
	var kept []bool
	for _, v := range got {
		kept = append(kept, v.Kept)
	}
	if want := []bool{false, true, true}; !slices.Equal(kept, want) {
		t.Errorf("kept %v, want %v: the copy with 2 signatures and the other record", kept, want)
	}
}

func TestAKeptRecordWaitsForARenderOnlyWhenItCanRevokeWhatTheLiveGenerationDoesNot(t *testing.T) {
	for _, row := range []struct {
		name    string
		verdict RecordVerdict
		waits   bool
	}{
		{"an accepted record", RecordVerdict{Verdict: Verdict{Outcome: Accepted}, Kept: true}, true},
		{"a record kept refused", RecordVerdict{Verdict: Verdict{Refused, bundle.ErrScope}, Kept: true}, false},
		{"an exempt copy that replaces a quarantined record", RecordVerdict{Verdict: Verdict{Outcome: Accepted}, Kept: true, exempt: true}, false},
	} {
		if got := row.verdict.Waits(); got != row.waits {
			t.Errorf("%s: Waits = %v; want %v", row.name, got, row.waits)
		}
	}
}
