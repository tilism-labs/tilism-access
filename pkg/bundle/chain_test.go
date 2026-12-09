package bundle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signedGrants(t *testing.T, namespace string, g Grants, signers ...int) Parsed {
	t.Helper()
	var keys []ssh.Signer
	var trusted []ssh.PublicKey
	for _, n := range signers {
		s, err := ssh.NewSignerFromKey(testSeed(n))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, s)
		trusted = append(trusted, s.PublicKey())
	}
	p, err := Parse(verifyBy(t, namespace, grantsBytes(t, g), trusted, keys...))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestCheckChainHoldsADocumentToTheAppliedHeadAndItsOwnerSigners(t *testing.T) {
	applied := signedGrants(t, NamespaceGrants, baseGrants(), 1, 2)
	head := applied.Head()
	asDelegated := head
	asDelegated.Delegated, asDelegated.Version, asDelegated.Previous, asDelegated.Hash = true, 3, head.Hash, "sha256:"+zeros(63)+"d"
	inRun := func(version uint64) Head {
		h := asDelegated
		h.Version = version
		return h
	}
	next := func(version uint64, previous string, edit func(*Grants)) Grants {
		g := baseGrants()
		g.Version, g.Previous = version, previous
		if edit != nil {
			edit(&g)
		}
		return g
	}
	guardedDoc := baseGrants()
	guardedDoc.AdminKeys, guardedDoc.AdminThreshold, guardedDoc.RecoveryKeys = NewList(testKey(1), testKey(2), testKey(11)), 1, NewList(testKey(2))
	guarded := signedGrants(t, NamespaceGrants, guardedDoc, 1).Head()
	floored := guarded
	floored.Threshold = 2
	unthresholded := guarded
	unthresholded.AdminThreshold = 0
	after := func(edit func(*Grants)) Grants {
		g := guardedDoc
		g.Version, g.Previous = 3, guarded.Hash
		if edit != nil {
			edit(&g)
		}
		return g
	}
	twinOf2 := testFIDOTwin(testKey(2))
	const owner, delegated = NamespaceGrants, NamespaceGrantsDelegated
	const recoverySigns, noneSigns = 1, 2
	for _, row := range []struct {
		name                    string
		head                    Head
		namespace               string
		doc                     Grants
		signers                 []int
		replaced                bool
		want                    error
		count2                  int
		replaces                bool
		ownerVersion, wantOwner uint64
	}{
		{name: "an owner document that follows", head: head, namespace: owner, doc: next(3, head.Hash, nil), signers: []int{1, 2}},
		{name: "an owner step of 1,000", head: head, namespace: owner, doc: next(1002, head.Hash, nil), signers: []int{1, 2}},
		{name: "an owner step of 1,001", head: head, namespace: owner, doc: next(1003, head.Hash, nil), signers: []int{1, 2}, want: ErrStep},
		{name: "a delegated document that follows", head: head, namespace: delegated, doc: next(3, head.Hash, nil), signers: []int{8, 9}},
		{name: "a delegated step of 2", head: head, namespace: delegated, doc: next(4, head.Hash, nil), signers: []int{8, 9}, want: ErrStep},
		{name: "a previous that is not the applied hash", head: head, namespace: owner, doc: next(3, "sha256:"+zeros(64), nil), signers: []int{1, 2}, want: ErrChain},
		{name: "1 of 2 admin signers", head: head, namespace: owner, doc: next(3, head.Hash, nil), signers: []int{1}, want: ErrQuorum},
		{name: "a step over 1,000 and 1 of 2 admin signers", head: head, namespace: owner, doc: next(1003, head.Hash, nil), signers: []int{1}, want: ErrStep},

		{name: "a change that is not against the recovery keys, which a key that is no recovery key signed", head: guarded, namespace: owner,
			doc: after(func(g *Grants) { g.Expires++ }), signers: []int{1}},
		{name: "a thief at threshold 1 who drops the recovery key and replaces the admin keys", head: guarded, namespace: owner,
			doc: after(func(g *Grants) { g.AdminKeys, g.RecoveryKeys = NewList(testKey(1), testKey(13)), List[string]{} }), signers: []int{1}, want: ErrQuorum, count2: recoverySigns},
		{name: "a rewrite of the recovery key as its FIDO twin, which a key that is no recovery key signed", head: guarded, namespace: owner,
			doc: after(func(g *Grants) {
				g.AdminKeys, g.RecoveryKeys = NewList(testKey(1), twinOf2, testKey(11)), NewList(twinOf2)
			}), signers: []int{1}, want: ErrQuorum, count2: recoverySigns},
		{name: "a change of the threshold, which a key that is no recovery key signed", head: guarded, namespace: owner,
			doc: after(func(g *Grants) { g.AdminThreshold = 2 }), signers: []int{1}, want: ErrQuorum, count2: recoverySigns},
		{name: "a change of the threshold, which the recovery key signed", head: guarded, namespace: owner,
			doc: after(func(g *Grants) { g.AdminThreshold = 2 }), signers: []int{2}},
		{name: "a first recovery key after an applied document with none, which every admin key signed", head: head, namespace: owner,
			doc: next(3, head.Hash, func(g *Grants) { g.RecoveryKeys = NewList(testKey(2)) }), signers: []int{1, 2}, want: ErrQuorum, count2: noneSigns},
		{name: "a head whose threshold a floor raised, and a document at the applied threshold that no recovery key signed", head: floored, namespace: owner,
			doc: after(nil), signers: []int{1, 11}},
		{name: "a hand-built head that leaves its own admin_threshold at 0", head: unthresholded, namespace: owner,
			doc: after(nil), signers: []int{1}, want: ErrInvalid},

		{name: "a document for another tenant", head: head, namespace: owner, doc: next(3, head.Hash, func(g *Grants) { g.Tenant = tenantB }), signers: []int{1, 2}, want: ErrScope},
		{name: "a document for another server", head: head, namespace: owner, doc: next(3, head.Hash, onServer("s3")), signers: []int{1, 2}, want: ErrScope},
		{name: "a document that an owner replaced", head: head, namespace: delegated, doc: next(3, head.Hash, nil), signers: []int{8, 9}, replaced: true, want: ErrReplaced},
		{name: "an owner document at the version of an applied owner one", head: head, namespace: owner, doc: next(2, head.Previous, nil), signers: []int{1, 2}, want: ErrStale},
		{name: "an owner document with the previous and version of an applied delegated one", head: asDelegated, namespace: owner,
			doc: next(3, head.Hash, nil), signers: []int{1, 2}, replaces: true, wantOwner: 3},
		{name: "the same, with 1 signer", head: asDelegated, namespace: owner, doc: next(3, head.Hash, nil), signers: []int{1}, want: ErrQuorum},
		{name: "a delegated document at the version of an applied delegated one", head: asDelegated, namespace: delegated,
			doc: next(3, head.Hash, nil), signers: []int{8, 9}, want: ErrStale},

		{name: "a delegated document that is the 64th of its run", head: inRun(66), namespace: delegated,
			doc: next(67, inRun(66).Hash, nil), signers: []int{8, 9}, ownerVersion: 3, wantOwner: 3},
		{name: "a delegated document that would be the 65th of its run", head: inRun(67), namespace: delegated,
			doc: next(68, inRun(67).Hash, nil), signers: []int{8, 9}, ownerVersion: 3, want: ErrStep},
		{name: "a delegated document after a delegated head with no owner version", head: asDelegated, namespace: delegated,
			doc: next(4, asDelegated.Hash, nil), signers: []int{8, 9}, want: ErrInvalid},
		{name: "a delegated document after a delegated head with an owner version at its own", head: asDelegated, namespace: delegated,
			doc: next(4, asDelegated.Hash, nil), signers: []int{8, 9}, ownerVersion: 3, want: ErrInvalid},
		{name: "an owner document after a run of 64, which ends it", head: inRun(67), namespace: owner,
			doc: next(68, inRun(67).Hash, nil), signers: []int{1, 2}, ownerVersion: 3, wantOwner: 68},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := signedGrants(t, row.namespace, row.doc, row.signers...)
			var replaced []string
			if row.replaced {
				replaced = []string{p.Hash()}
			}
			step, err := checkChain(Current{Head: row.head, OwnerVersion: row.ownerVersion}, p, replaced)
			if !errors.Is(err, row.want) {
				t.Fatalf("checkChain = %v; want %v", err, row.want)
			}
			got := 0
			if recovery := (*RecoveryError)(nil); errors.As(err, &recovery) {
				got = map[bool]int{false: recoverySigns, true: noneSigns}[recovery.Designation]
			}
			if got != row.count2 {
				t.Errorf("checkChain = %v; want the count-2 refusal %d, which is 0 for none, 1 for a recovery key's and 2 for a designation's", err, row.count2)
			}
			if want := map[bool]string{true: row.head.Hash}[row.replaces]; err == nil && step.Replaces != want {
				t.Errorf("Step.Replaces = %q; want %q", step.Replaces, want)
			}
			if err == nil && row.wantOwner != 0 && step.OwnerVersion != row.wantOwner {
				t.Errorf("Step.OwnerVersion = %d; want %d", step.OwnerVersion, row.wantOwner)
			}
		})
	}
	t.Run("a revocation record", func(t *testing.T) {
		ver, _ := verify(t, NamespaceRevokeOwner, []byte(revocationDoc(t, KindRevokeOwner)))
		p, err := Parse(ver)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := checkChain(Current{Head: head}, p, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("checkChain = %v; want ErrInvalid", err)
		}
	})
}

func onServer(name string) func(*Grants) {
	return func(g *Grants) {
		g.Server = name
		d, _ := g.Delegations.Get("ci")
		d.Scope.Hosts = NewList("s2", name)
		g.Delegations = put(g.Delegations, "ci", d)
	}
}

func zeros(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '0'
	}
	return string(b)
}

type dssType struct{ ssh.PublicKey }

func (dssType) Type() string { return "ssh-dss" }

func TestNewAnchorRefusesAnAnchorThatCouldNotHaveBeenEnrolled(t *testing.T) {
	twin := twinOf(pub(1))
	seventeen := pubs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17)
	for _, row := range []struct {
		name                 string
		tenant               string
		server               string
		keys                 []ssh.PublicKey
		threshold            int
		want                 error
		breakGlass, recovery []ssh.PublicKey
	}{
		{"2 keys and a threshold of 2", tenantA, "s2", pubs(1, 2), 2, nil, nil, nil},
		{"a tenant that is a host name", "a1.example.test", "s2", pubs(1, 2), 2, ErrName, nil, nil},
		{"a server that is no host name", tenantA, "S 2", pubs(1, 2), 2, ErrName, nil, nil},
		{"15 keys and a threshold of 15", tenantA, "s2", pubs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15), 15, nil, nil, nil},
		{"no key", tenantA, "s2", nil, 1, ErrInvalid, nil, nil},
		{"a nil key", tenantA, "s2", []ssh.PublicKey{pub(1), nil}, 1, ErrKey, nil, nil},
		{"a threshold of 0", tenantA, "s2", pubs(1, 2), 0, ErrInvalid, nil, nil},
		{"a threshold above the number of keys", tenantA, "s2", pubs(1, 2), 3, ErrInvalid, nil, nil},
		{"a threshold of 16", tenantA, "s2", pubs(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), 16, ErrInvalid, nil, nil},
		{"a key and its FIDO twin", tenantA, "s2", append(pubs(2), pub(1), twin), 2, ErrKey, nil, nil},
		{"a key of type ssh-dss", tenantA, "s2", []ssh.PublicKey{pub(1), dssType{pub(2)}}, 1, ErrKey, nil, nil},
		{"a certificate", tenantA, "s2", []ssh.PublicKey{pub(1), &ssh.Certificate{Key: pub(2)}}, 1, ErrKey, nil, nil},
		{"17 keys, over the 16 that an anchor may hold", tenantA, "s2", seventeen, 2, ErrLimit, nil, nil},
		{"16 break-glass keys and 4 recovery keys", tenantA, "s2", pubs(1, 2), 2, nil, seventeen[1:], pubs(1, 2, 3, 4)},
		{"17 break-glass keys, over the 16 that a document may hold", tenantA, "s2", pubs(1, 2), 2, ErrLimit, seventeen, nil},
		{"5 recovery keys, over the 4 that a document may hold", tenantA, "s2", pubs(1, 2), 2, ErrLimit, nil, pubs(1, 2, 3, 4, 5)},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := NewAnchor(row.tenant, row.server, row.keys, row.threshold, row.breakGlass, row.recovery, 0); !errors.Is(err, row.want) {
				t.Errorf("NewAnchor = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCheckFirstHoldsTheFirstDocumentToTheAnchor(t *testing.T) {
	anchor, err := NewAnchor(tenantA, "s2", pubs(1, 2), 2, pubs(10), nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0)
	other := baseGrants()
	other.Tenant = tenantB
	elsewhere := baseGrants()
	onServer("s3")(&elsewhere)
	old := baseGrants()
	old.Version = 1
	reworded := baseGrants()
	reworded.AdminKeys = NewList(testKey(2)+" laptop", testKey(1)+" phone")
	moreAdmins := baseGrants()
	moreAdmins.AdminKeys = NewList(testKey(1), testKey(2), testKey(11))
	lowerThreshold := baseGrants()
	lowerThreshold.AdminThreshold = 1
	otherBreakGlass := baseGrants()
	otherBreakGlass.BreakGlass = NewList(testKey(12))
	withRecovery := baseGrants()
	withRecovery.RecoveryKeys = NewList(testKey(1))
	expired := baseGrants()
	expired.Expires = now.Unix()
	for _, row := range []struct {
		name      string
		anchor    Anchor
		namespace string
		doc       Grants
		signers   []int
		want      error
	}{
		{"a document with a previous that the quorum signed, which a host that enrols at the head has", anchor, NamespaceGrants, baseGrants(), []int{1, 2}, nil},
		{"1 of 2 admin signers", anchor, NamespaceGrants, baseGrants(), []int{1}, ErrQuorum},
		{"a delegated document", anchor, NamespaceGrantsDelegated, baseGrants(), []int{8, 9}, ErrInvalid},
		{"a document for another tenant", anchor, NamespaceGrants, other, []int{1, 2}, ErrScope},
		{"a document for another server", anchor, NamespaceGrants, elsewhere, []int{1, 2}, ErrScope},
		{"the anchor's admin keys in another order and with other comments", anchor, NamespaceGrants, reworded, []int{1, 2}, nil},
		{"a document with an admin key that the anchor does not hold", anchor, NamespaceGrants, moreAdmins, []int{1, 2}, ErrScope},
		{"a document with another admin_threshold than the anchor", anchor, NamespaceGrants, lowerThreshold, []int{1, 2}, ErrScope},
		{"a document with other break-glass keys than the anchor", anchor, NamespaceGrants, otherBreakGlass, []int{1, 2}, ErrScope},
		{"a document with a recovery key that the anchor does not hold", anchor, NamespaceGrants, withRecovery, []int{1, 2}, ErrScope},
		{"a document below the head that the anchor enrolled at", anchor, NamespaceGrants, old, []int{1, 2}, ErrStale},
		{"a document that expired at the host's time mark", anchor, NamespaceGrants, expired, []int{1, 2}, ErrStale},
		{"an expired document and 1 of 2 admin signers", anchor, NamespaceGrants, expired, []int{1}, ErrStale},
		{"an anchor that NewAnchor did not make", Anchor{}, NamespaceGrants, baseGrants(), []int{1, 2}, ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckFirst(row.anchor, signedGrants(t, row.namespace, row.doc, row.signers...), now); !errors.Is(err, row.want) {
				t.Errorf("CheckFirst = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCheckNextRunsTheDelegatesCheckForADelegatedDocument(t *testing.T) {
	appliedDoc := signedGrants(t, NamespaceGrants, delegatedApplied(), 1, 2)
	head := appliedDoc.Head()
	g := delegatedApplied()
	g.Version, g.Previous = 3, head.Hash
	g.Accounts = put(g.Accounts, "deploy", Account{Bounded: mustAccount(&g, "deploy").Bounded})
	byQuorum := signedGrants(t, NamespaceGrantsDelegated, g, 8, 9)
	byOne := signedGrants(t, NamespaceGrantsDelegated, g, 8)
	lookalike := delegatedApplied()
	lookalike.Previous = "sha256:" + zeros(63) + "1"
	otherDoc := signedGrants(t, NamespaceGrants, lookalike, 1, 2)
	acrossApplied, acrossNext := delegatedPair(t, NamespaceGrantsDelegated, []int{8, 30}, 8, 30)
	strayApplied, strayNext := delegatedPair(t, NamespaceGrantsDelegated, []int{8, 9, 77}, 8, 77)
	for _, row := range []struct {
		name    string
		applied Current
		next    Parsed
		want    error
		via     string
	}{
		{"a delegated document that the delegation's quorum signed", appliedDoc.Current(), byQuorum, nil, ""},
		{"a delegated document that 1 key of a quorum of 2 signed", appliedDoc.Current(), byOne, ErrInvalid, "its quorum is 2"},
		{"a delegated document, with no applied document to compare", Current{Head: head}, byQuorum, ErrInvalid, ""},
		{"a delegated document, with an applied document that is not the head", Current{Head: head, Doc: &otherDoc}, byQuorum, ErrInvalid, ""},
		{"a delegated document signed by keys of 2 delegations", acrossApplied.Current(), acrossNext, ErrInvalid, "2 delegations"},
		{"a delegated document signed by a key of no delegation", strayApplied.Current(), strayNext, ErrInvalid, "no key of any delegation"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := CheckNext(row.applied, row.next, nil, delegatedNow)
			if !errors.Is(err, row.want) || (row.via != "" && (err == nil || !strings.Contains(err.Error(), row.via))) {
				t.Errorf("CheckNext = %v; want %v with %q", err, row.want, row.via)
			}
		})
	}
	t.Run("an owner document, which needs only the head", func(t *testing.T) {
		o := delegatedApplied()
		o.Version, o.Previous = 3, head.Hash
		next := signedGrants(t, NamespaceGrants, o, 1, 2)
		if _, err := CheckNext(Current{Head: head}, next, nil, delegatedNow); err != nil {
			t.Errorf("CheckNext = %v; want none", err)
		}
	})
}

func TestAHandBuiltCurrentWithNoGrantsDocumentIsRefusedNotPanickedOn(t *testing.T) {
	appliedDoc := signedGrants(t, NamespaceGrants, delegatedApplied(), 1, 2)
	ver, _ := verify(t, NamespaceRevokeOwner, revocationBytes(t, baseRevocation(KindRevokeOwner)))
	r, err := Parse(ver)
	if err != nil {
		t.Fatalf("Parse of the revocation: %v", err)
	}
	o := delegatedApplied()
	o.Version, o.Previous = 3, appliedDoc.Head().Hash
	ownerNext := signedGrants(t, NamespaceGrants, o, 1, 2)
	held := Current{Head: appliedDoc.Head(), Doc: &r}
	for _, row := range []struct {
		name string
		call func() error
	}{
		{"CheckStep with an owner document as next", func() error { _, err := CheckStep(held, ownerNext, nil); return err }},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.call(); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s = %v; want ErrInvalid", row.name, err)
			}
		})
	}
}

func TestCheckStepIsCheckNextWithoutTheTimeBounds(t *testing.T) {
	appliedDoc := signedGrants(t, NamespaceGrants, delegatedApplied(), 1, 2)
	g := delegatedApplied()
	g.Version, g.Previous = 3, appliedDoc.Head().Hash
	g.Accounts = put(g.Accounts, "deploy", Account{Bounded: mustAccount(&g, "deploy").Bounded})
	d, _ := g.Delegations.Get("ci")
	lapsed := time.Unix(d.Expires, 0)
	for _, row := range []struct {
		name   string
		next   Parsed
		now    time.Time
		stepOK bool
	}{
		{"a delegated step whose delegation has expired", signedGrants(t, NamespaceGrantsDelegated, g, 8, 9), lapsed, true},
		{"a delegated step that 1 key of a quorum of 2 signed", signedGrants(t, NamespaceGrantsDelegated, g, 8), delegatedNow, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, errNext := CheckNext(appliedDoc.Current(), row.next, nil, row.now)
			_, errStep := CheckStep(appliedDoc.Current(), row.next, nil)
			switch {
			case errNext == nil:
				t.Fatal("CheckNext accepted the document, which the row needs refused")
			case row.stepOK && errStep != nil:
				t.Errorf("CheckStep = %v; want none", errStep)
			case !row.stepOK && (errStep == nil || errStep.Error() != errNext.Error()):
				t.Errorf("CheckStep = %v; want CheckNext's refusal %v", errStep, errNext)
			}
		})
	}
}
