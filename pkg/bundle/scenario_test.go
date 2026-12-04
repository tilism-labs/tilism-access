package bundle

import (
	"cmp"
	"iter"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

var (
	hostScenarios  = []string{"replay-retired", "rotate-narrowing"}
	proofScenarios = []string{"stale-old-nonce", "withheld-host-loses"}
)

func TestEveryRevocationScenarioReachesItsWant(t *testing.T) {
	cases, err := testvectors.LoadRevocation()
	if err != nil {
		t.Fatal(err)
	}
	var ran, other []string
	for _, c := range cases {
		if c.ProvesSync() {
			other = append(other, c.ID)
			continue
		}
		ran = append(ran, c.ID)
		t.Run(c.ID, func(t *testing.T) {
			h := &scenarioHost{t: t, c: c}
			for i, s := range c.Steps.All() {
				h.take(s)
				h.holds(i+1, s.Want)
			}
		})
	}
	if !slices.Equal(ran, hostScenarios) || !slices.Equal(other, proofScenarios) {
		t.Errorf("this test ran %v and left %v to the host's proof check, want %v and %v", ran, other, hostScenarios, proofScenarios)
	}
}

type scenarioHost struct {
	t        *testing.T
	c        testvectors.RevocationCase
	g        Grants
	applied  string
	mark     time.Time
	kept     []Stored
	received []string
}

func (h *scenarioHost) take(s testvectors.RevocationStep) {
	h.t.Helper()
	switch s.Op {
	case testvectors.OpApply:
		h.apply(s.Document)
	case testvectors.OpReceive:
		for _, name := range s.Records.All() {
			h.receive(name)
			h.received = append(h.received, name)
		}
	case testvectors.OpMark:
		h.mark = time.Unix(s.Mark, 0)
	case testvectors.OpFreshHost:
		fresh := &scenarioHost{t: h.t, c: h.c, mark: h.mark}
		fresh.apply(h.applied)
		for _, name := range h.received {
			fresh.receive(name)
		}
		*h = *fresh
	default:
		h.t.Fatalf("the op %s is the host's proof check's, and ProvesSync left this case here", s.Op)
	}
}

func (h *scenarioHost) apply(name string) {
	h.t.Helper()
	o, _ := h.c.Documents.Get(name)
	msg, sigs := h.c.Object(o)
	d, err := ParseDraft(KindGrants, msg)
	if err != nil {
		h.t.Fatalf("document %s: %v", name, err)
	}
	g, _ := d.DraftGrants()
	signedBy := g
	if h.applied != "" {
		signedBy = h.g
	}
	if len(h.signers(signedBy, NamespaceGrants, msg, sigs)) == 0 {
		h.t.Fatalf("document %s: no signature verifies under the admin keys", name)
	}
	h.g, h.applied = g, name
	for i, st := range h.kept {
		if !st.Refused {
			continue
		}
		adm, err := ReadmitStored(h.g, []Stored{st}, h.records(), h.mark)
		if err != nil {
			h.t.Fatal(err)
		}
		h.kept[i].Refused = adm[0].Err != nil
	}
}

func (h *scenarioHost) receive(name string) {
	h.t.Helper()
	o, _ := h.c.Records.Get(name)
	msg, sigs := h.c.Object(o)
	signers := h.signers(h.g, o.Namespace, msg, sigs)
	id := RecordID(msg)
	if len(signers) == 0 || slices.ContainsFunc(h.kept, func(st Stored) bool { return st.ID == id }) {
		return
	}
	st := Stored{ID: id, Namespace: o.Namespace, Signers: signers, Load: func() ([]byte, error) { return msg, nil }}
	adm, err := ReadmitStored(h.g, []Stored{st}, h.records(), h.mark)
	if err != nil {
		h.t.Fatal(err)
	}
	st.Refused = adm[0].Err != nil
	h.kept = append(h.kept, st)
}

func (h *scenarioHost) signers(g Grants, namespace string, msg []byte, sigs [][]byte) []ssh.PublicKey {
	keys, _ := NamespaceKeys(g, namespace)
	var out []ssh.PublicKey
	for _, sig := range sigs {
		k, err := sshsig.Verify(keys, namespace, msg, sig)
		if err == nil && !slices.ContainsFunc(out, func(o ssh.PublicKey) bool { return blob(o) == blob(k) }) {
			out = append(out, k)
		}
	}
	return out
}

func (h *scenarioHost) records() iter.Seq2[Stored, error] {
	return func(yield func(Stored, error) bool) {
		for _, st := range h.kept {
			if !yield(st, nil) {
				return
			}
		}
	}
}

// holds fails the test unless the host's digest and active entries are want's. The active entries are those of the walk
// that [RevokeFrom] renders from, since a render's [Revoked] names what is revoked, not the entries that revoke it.
func (h *scenarioHost) holds(step int, want testvectors.RevocationWant) {
	h.t.Helper()
	set, err := DigestOf(h.g, h.records(), h.mark)
	if err != nil {
		h.t.Fatalf("step %d: DigestOf: %v", step, err)
	}
	if set.Digest() != want.Digest || uint64(set.Len()) != want.Count { //nolint:gosec // a count is not negative
		h.t.Fatalf("step %d: digest %s of %d records, want %s of %d", step, set.Digest(), set.Len(), want.Digest, want.Count)
	}
	var got []testvectors.RevocationActive
	src := newStoredSource(newScope(h.g), h.records())
	w, err := newWalk(src.s, src)
	if err == nil {
		err = w.active(h.mark, func(a activeItem) bool {
			got = append(got, testvectors.RevocationActive{ID: a.rec.id, Index: uint64(a.i)}) //nolint:gosec // an index is not negative
			return true
		})
	}
	if err != nil {
		h.t.Fatalf("step %d: the walk of RevokeFrom: %v", step, err)
	}
	slices.SortFunc(got, func(a, b testvectors.RevocationActive) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Index, b.Index))
	})
	var wantActive []testvectors.RevocationActive
	for _, a := range want.Active.All() {
		wantActive = append(wantActive, a)
	}
	if !slices.Equal(got, wantActive) {
		h.t.Fatalf("step %d: active entries %v, want %v", step, got, wantActive)
	}
}
