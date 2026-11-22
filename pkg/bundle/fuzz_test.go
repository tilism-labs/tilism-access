package bundle

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var sentinels = []error{ErrNotCanonical, ErrDuplicateKey, ErrUnknownField, ErrMissingField, ErrFieldType, ErrLimit, ErrUnsupported, ErrName, ErrKey, ErrInvalid, ErrScope, ErrQuorum, ErrCap}

func isRefusal(err error) bool {
	for _, s := range sentinels {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

func FuzzParseDraft(f *testing.F) {
	doc := grantsDoc()
	f.Add([]byte(doc))
	f.Add([]byte(` ` + doc))
	for _, sw := range [][2]string{
		{`"admin_threshold":2`, `"admin_threshold":3`},
		{`"deploy@s2"`, `"toor@s2"`},
		{`"sudo":["/usr/bin/systemctl restart caddy"]`, `"sudo":["/usr/bin/*"]`},
		{`"account":"ops"`, `"account":"ops","edit":[]`},
		{`"routine_sync_hours":24`, `"routine_sync_hours":0`},
		{`"version":2`, `"version":0`},
		{`"tenant":"` + tenantA + `"`, `"tenant":".."`},
	} {
		f.Add([]byte(strings.Replace(doc, sw[0], sw[1], 1)))
	}
	f.Add([]byte(`{"expires":1,"server":"s","tenant":"t","version":0}`))
	f.Add([]byte(`{"expires":1,"expires":1}`))
	f.Add([]byte(`{"Expires":1}`))
	f.Add([]byte(`{"tenant":"\ud800"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := ParseDraft(KindGrants, raw)
		if err != nil {
			if !isRefusal(err) {
				t.Fatalf("a refusal that wraps no sentinel: %v", err)
			}
			return
		}
		out, err := canon.Encode(d.grants)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
	})
}

var revocationKinds = []Kind{KindRevokeOwner, KindRevokeNarrowing, KindRevokeAgent, KindRevokeDelegated}

func revocationSeeds(f *testing.F) {
	f.Helper()
	for i, kind := range revocationKinds {
		doc := baseRevocation(kind)
		for set := range signerSets {
			f.Add(append([]byte{byte(i), byte(set)}, revocationBytes(f, doc)...))
		}
	}
	owner := baseRevocation(KindRevokeOwner)
	for _, add := range [][]Target{
		{{CA: testKey(1), Serial: 1}},
		{{CA: testKey(5), Principal: "ops@s2"}},
		{{CA: testKey(5), Principal: "deploy@s2", Command: "/usr/local/bin/deploy"}},
		{{Key: testKey(2)}},
		{{Key: testFIDOTwin(testKey(2))}},
		{{Key: testKey(3), Of: validRef}},
	} {
		owner.Add = NewList(add...)
		f.Add(append([]byte{0, 1}, revocationBytes(f, owner)...))
	}
	owner.Add, owner.Clear = List[Target]{}, NewList(validRef)
	f.Add(append([]byte{0, 0}, revocationBytes(f, owner)...))
	owner.Clear, owner.Retire = List[Ref]{}, NewList(validRef.Record)
	f.Add(append([]byte{0, 1}, revocationBytes(f, owner)...))
	f.Add([]byte{0, 0, '{', '}'})
	f.Add([]byte{3, 0, '{', '"', 'a', 'd', 'd', '"', ':', '[', ']', '}'})
}

var signerSets = [][]int{{1}, {1, 2}, {3}, {6}, {8}, {9}, {8, 9}, {11}}

func FuzzParseRevocation(f *testing.F) {
	revocationSeeds(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) < 2 {
			return
		}
		kind, raw := revocationKinds[int(in[0])%len(revocationKinds)], in[2:]
		d, err := ParseDraft(kind, raw)
		if err != nil {
			if !isRefusal(err) {
				t.Fatalf("a refusal that wraps no sentinel: %v", err)
			}
			return
		}
		out, err := canon.Encode(d.revocation)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
		if _, err := newItems(*d.revocation); err != nil {
			t.Fatalf("Parse accepted %q, which Admit cannot read: %v", raw, err)
		}
	})
}

func FuzzAdmitRevocation(f *testing.F) {
	revocationSeeds(f)
	g := revGrants()
	// Keyed by secret, so that the FIDO twin of an admin key counts as that key.
	admin := map[string]bool{sshsig.SecretID(pub(1)): true, sshsig.SecretID(pub(2)): true, sshsig.SecretID(pub(10)): true}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) < 2 {
			return
		}
		kind, set, raw := revocationKinds[int(in[0])%len(revocationKinds)], signerSets[int(in[1])%len(signerSets)], in[2:]
		d, err := ParseDraft(kind, raw)
		if err != nil {
			return
		}
		rev := *d.revocation
		rec, err := admit(g, nil, rev, RecordID(raw), pubs(set...), hostNow)
		if err != nil {
			if !isRefusal(err) {
				t.Fatalf("a refusal that wraps no sentinel: %v", err)
			}
			return
		}
		for _, it := range rec.items {
			switch kind {
			case KindRevokeOwner:
				if it.kind == tKey && admin[sshsig.SecretID(it.key)] && !rec.Refused() {
					t.Fatalf("an owner record revokes the admin or break-glass key %v", it.key.Type())
				}
				if it.need > rec.Signers() && !rec.Refused() {
					t.Fatalf("an owner entry needs %d signatures and the record has %d", it.need, rec.Signers())
				}
			case KindRevokeNarrowing:
				if it.kind == tKey || blob(it.ca) != blobOf(g.RoutineCA) {
					t.Fatalf("a narrowing record revokes %+v, which is not under the routine CA", it)
				}
			case KindRevokeAgent:
				if it.kind != tKey && it.kind != tID {
					t.Fatalf("an agent record revokes %+v", it)
				}
			case KindRevokeDelegated:
				if it.kind != tSerial && it.kind != tID {
					t.Fatalf("a delegate record revokes %+v", it)
				}
			case KindGrants, KindGrantsDelegated, KindSync:
			}
		}
		r := Revoke(g, []Record{rec}, hostNow)
		for _, k := range r.Keys() {
			if admin[sshsig.SecretID(k)] {
				t.Fatalf("a record of the role %v revokes an admin or break-glass key", kind)
			}
		}
		out := r.Subtract(g)
		if _, err := canon.Encode(&out); err != nil {
			t.Fatalf("the subtracted document does not encode: %v", err)
		}
	})
}

var basisEdits = []func(*Grants){
	func(g *Grants) { g.RoutineCA = testKey(8) },
	func(g *Grants) { g.NarrowingKey = "" },
	func(g *Grants) { g.Agents = ents[Agent]() },
	func(g *Grants) { g.Agents = put(g.Agents, "agent-z", Agent{Keys: NewList(testKey(20), testKey(5))}) },
	func(g *Grants) { g.Delegations = editCI(*g, func(d *Delegation) { d.Scope.Kinds = NewList("policy") }) },
	func(g *Grants) {
		g.Delegations = editCI(*g, func(d *Delegation) { d.Keys = NewList(testKey(11), testKey(5)) })
	},
	func(g *Grants) { g.AdminKeys = NewList(testKey(1), testKey(2), testKey(8)) },
	func(g *Grants) {
		g.Delegations = put(g.Delegations, "dev", Delegation{Keys: NewList(testKey(4)), Scope: DelegationScope{Kinds: NewList("cert")}})
	},
}

func editCI(g Grants, edit func(*Delegation)) Entries[Delegation] {
	d, _ := g.Delegations.Get("ci")
	edit(&d)
	return put(g.Delegations, "ci", d)
}

func FuzzScopeBasis(f *testing.F) {
	revocationSeeds(f)
	type doc struct {
		s     scope
		bases *Bases
	}
	docs := make([]doc, 1<<len(basisEdits))
	for mask := range docs {
		g := baseGrants()
		for i, edit := range basisEdits {
			if mask&(1<<i) != 0 {
				edit(&g)
			}
		}
		docs[mask] = doc{newScope(g), NewBases(g)}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) < 2 {
			return
		}
		kind, raw := revocationKinds[int(in[0])%len(revocationKinds)], in[2:]
		d, err := ParseDraft(kind, raw)
		if err != nil || kind == KindRevokeOwner {
			return
		}
		rev := *d.revocation
		fp, err := FootprintOf(rev)
		if err != nil {
			t.Fatal(err)
		}
		scoped := map[string]bool{}
		for _, doc := range docs {
			_, err := holdToRole(doc.s, cand{rev: rev, id: RecordID(raw), unsigned: true})
			basis, scope := doc.bases.Of(fp), errors.Is(err, ErrScope)
			if was, ok := scoped[basis]; ok && was != scope {
				t.Fatalf("2 documents give %s the basis %s and refuse it with Scope %v and %v", raw, basis, was, scope)
			}
			scoped[basis] = scope
		}
	})
}
