//go:build unix

package verify

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/testvectors"
)

var scenarios = []string{"replay-retired", "rotate-narrowing", "stale-old-nonce", "withheld-host-loses"}

var proofCheckSaid = map[uint64]string{1: "aud is", 2: "nonce is", 3: "host is", 5: "records is", 6: "ts is"}

func TestEveryRevocationScenarioReachesItsWant(t *testing.T) {
	cases, err := testvectors.LoadRevocation()
	if err != nil {
		t.Fatal(err)
	}
	var ran []string
	for _, c := range cases {
		ran = append(ran, c.ID)
		t.Run(c.ID, func(t *testing.T) {
			h := newScenarioHost(t, c, newFixture(t))
			for i, s := range c.Steps.All() {
				verdict, check := h.take(s)
				h.holds(i+1, s.Want, verdict, check)
			}
		})
	}
	if !slices.Equal(ran, scenarios) {
		t.Errorf("this test ran %v, want %v", ran, scenarios)
	}
}

type scenarioHost struct {
	t        *testing.T
	c        testvectors.RevocationCase
	x        fixture
	state    *fakeState
	check    *Checker
	spool    *spool.Spool
	mark     time.Time
	applied  string
	received []string
}

func newScenarioHost(t *testing.T, c testvectors.RevocationCase, x fixture) *scenarioHost {
	t.Helper()
	st := &fakeState{}
	return &scenarioHost{t: t, c: c, x: x, state: st, check: New(x.verifier, st, nil), spool: newSpool(t)}
}

func newSpool(t *testing.T) *spool.Spool {
	t.Helper()
	base := t.TempDir()
	modes := map[string]uint32{"inbox": spool.InboxMode, "outbox": spool.OutboxMode, "state": spool.StateMode}
	for name, mode := range modes {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Chmod(filepath.Join(base, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Chmod(base, spool.BaseMode); err != nil {
		t.Fatal(err)
	}
	s, err := spool.Open(base, spool.Layout{RootUID: os.Getuid(), SyncUID: os.Getuid(), SyncGID: os.Getgid()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func (h *scenarioHost) take(s testvectors.RevocationStep) (verdict string, check uint64) {
	h.t.Helper()
	switch s.Op {
	case testvectors.OpApply:
		h.apply(s.Document)
	case testvectors.OpReceive:
		for _, name := range s.Records.All() {
			h.receive(name)
			h.received = append(h.received, name)
		}
	case testvectors.OpFreshHost:
		fresh := newScenarioHost(h.t, h.c, h.x)
		fresh.mark = h.mark
		fresh.apply(h.applied)
		for _, name := range h.received {
			fresh.receive(name)
		}
		fresh.applied, fresh.received = h.applied, h.received
		*h = *fresh
	case testvectors.OpMark:
		h.mark = time.Unix(s.Mark, 0)
	case testvectors.OpReport:
		if err := h.spool.WriteApplied([]byte(s.Nonce), s.Nonce, h.spool.NextTS(h.mark.Unix())); err != nil {
			h.t.Fatal(err)
		}
	case testvectors.OpProof:
		return h.proof(s.Proof, time.Unix(s.Now, 0))
	default:
		h.t.Fatalf("the op %q is not an op of the revocation family", s.Op)
	}
	return "", 0
}

func (h *scenarioHost) apply(name string) {
	h.t.Helper()
	o, _ := h.c.Documents.Get(name)
	msg, sigs := h.c.Object(o)
	signedBy := h.grants()
	if h.state.applied == nil {
		d, err := bundle.ParseDraft(bundle.KindGrants, msg)
		if err != nil {
			h.t.Fatalf("document %s: %v", name, err)
		}
		signedBy, _ = d.DraftGrants()
	}
	keys, _ := bundle.NamespaceKeys(signedBy, bundle.NamespaceGrants)
	v, err := h.x.verifier.VerifyAll(h.t.Context(), keys, bundle.NamespaceGrants, msg, sigs, 1)
	if err != nil {
		h.t.Fatalf("document %s: %v", name, err)
	}
	p, err := bundle.Parse(v)
	if err != nil {
		h.t.Fatalf("document %s: %v", name, err)
	}
	if slices.ContainsFunc(h.state.records, func(st bundle.Stored) bool { return st.Refused }) {
		h.t.Fatalf("document %s: the host holds a refused record, which this test does not admit again", name)
	}
	h.state.applied, h.applied = &p, name
}

func (h *scenarioHost) receive(name string) {
	h.t.Helper()
	o, _ := h.c.Records.Get(name)
	msg, sigs := h.c.Object(o)
	verdicts, err := h.check.Records(h.t.Context(), []Signed{{Raw: msg, Sigs: sigs}}, h.mark, h.mark)
	if err != nil {
		h.t.Fatal(err)
	}
	v := verdicts[0]
	if !v.Kept {
		return
	}
	st := bundle.Stored{ID: bundle.RecordID(msg), Namespace: v.Namespace, Signers: v.Signers, Refused: v.Outcome == Refused,
		Load: func() ([]byte, error) { return msg, nil }}
	h.state.records = append(slices.DeleteFunc(h.state.records, func(held bundle.Stored) bool { return held.ID == st.ID }), st)
}

func (h *scenarioHost) proof(name string, now time.Time) (verdict string, check uint64) {
	h.t.Helper()
	o, _ := h.c.Proofs.Get(name)
	msg, sigs := h.c.Object(o)
	if len(sigs) != 1 {
		h.t.Fatalf("proof %s has %d signatures, and the loader holds a proof to 1", name, len(sigs))
	}
	nonces, err := h.spool.Nonces()
	if err != nil {
		h.t.Fatal(err)
	}
	want := Expect{Aud: h.c.Aud, Host: h.c.Host, Nonces: nonces, Records: h.digest().Digest(), Now: now}
	_, err = h.check.SyncProof(h.t.Context(), msg, sigs[0], want)
	switch {
	case err == nil:
		return testvectors.VerdictSync, 0
	case errors.Is(err, ErrWithheld):
		return testvectors.Refuse, 4
	case errors.Is(err, ErrNotSync):
		for _, n := range slices.Sorted(maps.Keys(proofCheckSaid)) {
			if strings.Contains(err.Error(), proofCheckSaid[n]) {
				return testvectors.Refuse, n
			}
		}
	}
	h.t.Fatalf("proof %s: %v, which no check of syncproof.md names", name, err)
	return "", 0
}

func (h *scenarioHost) grants() bundle.Grants {
	if h.state.applied == nil {
		return bundle.Grants{}
	}
	g, _ := h.state.applied.Grants()
	return g
}

func (h *scenarioHost) digest() bundle.Set {
	h.t.Helper()
	set, err := bundle.DigestOf(h.grants(), h.state.Records(h.t.Context()), h.mark)
	if err != nil {
		h.t.Fatal(err)
	}
	return set
}

func (h *scenarioHost) holds(step int, want testvectors.RevocationWant, verdict string, check uint64) {
	h.t.Helper()
	if set := h.digest(); set.Digest() != want.Digest || uint64(set.Len()) != want.Count { //nolint:gosec // a count is not negative
		h.t.Fatalf("step %d: digest %s of %d records, want %s of %d", step, set.Digest(), set.Len(), want.Digest, want.Count)
	}
	if verdict != want.Verdict || check != want.Check {
		h.t.Fatalf("step %d: verdict %q at check %d, want %q at check %d", step, verdict, check, want.Verdict, want.Check)
	}
	var got, wantActive []testvectors.RevocationActive
	for e, err := range bundle.ActiveEntriesKept(h.grants(), h.state.Records(h.t.Context()), h.mark) {
		if err != nil {
			h.t.Fatalf("step %d: %v", step, err)
		}
		got = append(got, testvectors.RevocationActive{ID: e.Record, Index: e.Index})
	}
	for _, a := range want.Active.All() {
		wantActive = append(wantActive, a)
	}
	if !slices.Equal(got, wantActive) {
		h.t.Fatalf("step %d: active entries %v, want %v", step, got, wantActive)
	}
}
