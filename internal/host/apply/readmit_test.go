package apply

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestReadmissionJudgesOnlyTheRecordsWhoseRefusalTheDocumentCouldChange(t *testing.T) {
	const flood = 600
	for _, c := range []struct {
		name     string
		delegate bool
		why      error
	}{
		{"a flood below a delegate's record, then its delegation added, then its key rotated", true, bundle.ErrScope},
		{"a flood refused for its signatures, from a role that the next document leaves as it was", false, bundle.ErrQuorum},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			narrowing, k1, k2 := signer(t, "narrowing"), signer(t, "delegate 1"), signer(t, "delegate 2")
			routine, other := signer(t, "routine ca").PublicKey(), signer(t, "other ca").PublicKey()
			base := func(g *bundle.Grants) { g.NarrowingKey, g.RoutineCA = line(narrowing.PublicKey()), line(routine) }
			withDelegate := func(k ssh.Signer) func(*bundle.Grants) { return withDelegations(t, base, delegation("x", k)) }
			first := r.doc(1, "", base, "ops")
			_, _, err := r.apply(Options{}, first)
			must(t, err)
			keep := r.refuser()
			above := ""
			if c.delegate {
				var in verify.Signed
				for ts := uint64(1); bundle.RecordID(in.Raw) <= "sha256:f"; ts++ {
					in = r.record(bundle.KindRevokeDelegated, bundle.Revocation{Role: "delegated:x", TS: ts,
						Add: bundle.NewList(bundle.Target{CA: line(k1.PublicKey()), Serial: 7})}, k1)
				}
				above = keep.signed(bundle.KindRevokeDelegated, in, bundle.ErrScope, k1)
			}
			for ts, n := uint64(1), 0; n < flood; ts++ {
				in := r.record(bundle.KindRevokeNarrowing, bundle.Revocation{TS: ts,
					Add: bundle.NewList(bundle.Target{CA: line(other), Serial: ts, NotAfter: nowUnix + 3600})}, narrowing)
				if above != "" && bundle.RecordID(in.Raw) > above {
					continue
				}
				keep.signed(bundle.KindRevokeNarrowing, in, c.why, narrowing)
				n++
			}
			b, last := newInbox(t), r.doc(2, hash(first), withAgent(t, base, signer(t, "laptop").PublicKey()), "ops")
			if c.delegate {
				second := r.doc(2, hash(first), withDelegate(k1), "ops")
				last = r.doc(3, hash(second), withDelegate(k2), "ops")
				b.put(wire.KindGrants, second)
			}
			b.put(wire.KindGrants, last)
			judged := 0
			r.writeFail = func(path string) error {
				if filepath.Base(filepath.Dir(path)) == "records" {
					judged++
				}
				return nil
			}
			_, _, err = r.walk(b)
			must(t, err)
			want := 0
			if c.delegate {
				want = 1
			}
			if got := r.refused(); r.appliedHash() != hash(last) || r.readmitting() || judged != want || len(got) != flood || slices.Contains(got, above) {
				t.Errorf("after the documents: applied %s, %d judged, %d refused, marker %v; want the last applied, %d judged, only the flood refused and no marker",
					r.appliedHash(), judged, len(got), r.readmitting(), want)
			}
		})
	}
}

func TestAReadmissionJudgesEachCandidateOnceUnderTheDocumentThatItWaitsFor(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T, x *readmission)
	}{
		{"a write that fails in the second batch, then the next run", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			ids, capped := x.refuse(verify.ReadmitBatch+6, bundle.ErrScope), x.refuse(1, bundle.ErrCap)
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), x.withAgent(), "ops"))
			x.countWrites(verify.ReadmitBatch + 2)
			_, _, err := x.walk(b)
			must(t, err)
			m, _, err := x.store().Readmitting(t.Context())
			must(t, err)
			judged := x.countWrites()
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			if m.After != ids[verify.ReadmitBatch-1] || *judged != 5 || !slices.Equal(x.refused(), capped) || x.readmitting() || !x.listed(x.agentKey) {
				t.Errorf("marker after %s, then %d judged, refused %q, marker %v, listed %v; want after %s, 5 judged, only the cap's refusal, no marker and the key revoked",
					m.After, *judged, x.refused(), x.readmitting(), x.listed(x.agentKey), ids[verify.ReadmitBatch-1])
			}
		}},
		{"a readmission whose cap refuses a record while a held record is quarantined, which holds the next document off", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.quarantineAtCap()
			ids := x.refuse(1, bundle.ErrScope)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			judged := x.countWrites()
			_, _, err := x.walk(b)
			must(t, err)
			if *judged != 0 || !slices.Equal(x.refused(), ids) || !x.readmitting() || x.appliedHash() != hash(second) {
				t.Errorf("%d verdicts written, refused %q, marker %v, applied %s; want none written, the record still refused with its basis, the marker kept and the second applied",
					*judged, x.refused(), x.readmitting(), x.appliedHash())
			}
			third := x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops")
			b = newInbox(t)
			b.put(wire.KindGrants, third)
			_, rep, err := x.walk(b)
			must(t, err)
			if *judged != 0 || !x.readmitting() || x.appliedHash() != hash(second) || linesWith(rep.Dangers, "supersedes") != 0 {
				t.Errorf("%d verdicts written, marker %v, applied %s, dangers %q; want none written, the marker kept, the second still applied and no supersede line",
					*judged, x.readmitting(), x.appliedHash(), rep.Dangers)
			}
		}},
		{"a walk that waits in its first batch and is cut, then the runs after the quarantine ends", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			damaged := x.quarantineAtCap()
			ids := x.refuse(2*verify.ReadmitBatch, bundle.ErrScope)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			x.onPoint = func(point string) {
				if point == "recorded" {
					x.clock = x.clock.Add(RunBudget)
				}
			}
			judged := x.countWrites()
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			_, _, err := x.walk(b)
			must(t, err)
			m, _, err := x.store().Readmitting(t.Context())
			must(t, err)
			if *judged != 0 || m.After != ids[verify.ReadmitBatch-1] || !m.Waits {
				t.Errorf("after the cut: %d judged, marker after %s, waits %v; want none judged and the marker after batch 1 with its wait kept", *judged, m.After, m.Waits)
			}
			must(t, os.Remove(damaged))
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			if m, ok, err := x.store().Readmitting(t.Context()); err != nil || !ok || m.After != "" || m.Waits || *judged != verify.ReadmitBatch {
				t.Errorf("after batch 2: %d judged, marker %+v, kept %v, %v; want batch 2 judged and the marker kept back at the start with no wait", *judged, m, ok, err)
			}
		}},
		{"a readmission that refuses a record for its signatures, then a document that gives the role its signer back", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			rotated := signer(t, "read 2")
			second := x.doc(2, hash(first), withAgent(t, func(g *bundle.Grants) { g.ReadKeys = bundle.NewList(line(rotated.PublicKey())) }, x.agentKey), "ops")
			third := x.doc(3, hash(second), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second, third)
			_, _, err := x.walk(b)
			must(t, err)
			if x.appliedHash() != hash(third) || x.refused() != nil || !x.listed(x.agentKey) {
				t.Errorf("applied %s, refused %q, listed %v; want the third applied and the record admitted under it", x.appliedHash(), x.refused(), x.listed(x.agentKey))
			}
		}},
		{"a delegate's new record signed by a key that the second of 2 documents moves into its delegation", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			kx, ky := signer(t, "delegate x"), signer(t, "delegate y")
			second := x.doc(2, hash(first), withDelegations(t, x.withRead, delegation("x", kx), delegation("y", ky)), "ops")
			third := x.doc(3, hash(second), withDelegations(t, x.withRead, delegation("x", kx, ky)), "ops")
			in := x.record(bundle.KindRevokeDelegated, bundle.Revocation{Role: "delegated:x", TS: 1_000,
				Add: bundle.NewList(bundle.Target{CA: line(kx.PublicKey()), Serial: 7})}, ky)
			b := newInbox(t)
			b.put(wire.KindGrants, second, third)
			b.put(wire.KindRevocation, in)
			_, _, err := x.walk(b)
			must(t, err)
			if st := x.kept(bundle.RecordID(in.Raw)); x.appliedHash() != hash(third) || st == nil || st.Refused {
				t.Errorf("applied %s, record %+v; want the third applied and the record kept active", x.appliedHash(), st)
			}
		}},
		{"a delegate's record co-signed by a key that no role held, then a document that gives its delegation that key", func(t *testing.T, x *readmission) {
			kx, ky, k2 := signer(t, "delegate x"), signer(t, "delegate y"), signer(t, "co-signer")
			first := x.begin(withDelegations(t, x.withRead, delegation("x", kx), delegation("y", ky)))
			in := x.record(bundle.KindRevokeDelegated, bundle.Revocation{Role: "delegated:x", TS: 1_000,
				Add: bundle.NewList(bundle.Target{CA: line(kx.PublicKey()), Serial: 7})}, ky, k2)
			id := bundle.RecordID(in.Raw)
			b := newInbox(t)
			b.put(wire.KindRevocation, in)
			_, _, err := x.walk(b)
			must(t, err)
			if st := x.kept(id); st == nil || !st.Refused || !onlySigner(st, ky) {
				t.Fatalf("after the record: %+v; want it kept refused, with the signer ky alone", st)
			}
			b = newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), withDelegations(t, x.withRead, delegation("x", kx, k2), delegation("y", ky)), "ops"))
			_, _, err = x.walk(b)
			must(t, err)
			st := x.kept(id)
			if st == nil || st.Refused || !onlySigner(st, ky) || !x.listed(certOf(t, kx, 7)) {
				t.Errorf("after the document: %+v, listed %v; want the record active, its signers still ky alone and kx's serial listed", st, x.listed(certOf(t, kx, 7)))
			}
		}},
		{"a document that a body applies, with no inbox", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			_, _, err := x.apply(Options{}, x.doc(2, hash(first), x.withAgent(), "ops"))
			must(t, err)
			if x.refused() != nil || !x.listed(x.agentKey) {
				t.Errorf("after the run: refused %q, listed %v; want the record admitted and live in the same run", x.refused(), x.listed(x.agentKey))
			}
		}},
		{"a revert with the marker unfinished, then a document forward", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			wider := x.doc(2, hash(first), x.withRead, "ops", "dev")
			_, _, err := x.apply(Options{ConfirmWithin: time.Hour}, wider)
			must(t, err)
			x.refuse(1, bundle.ErrScope)
			must(t, x.store().SetReadmitting(t.Context(), state.Readmission{Doc: hash(wider)}))
			x.clock = x.clock.Add(2 * time.Hour)
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			if got := len(x.refused()); x.appliedHash() != hash(first) || x.readmitting() || got != 1 || x.listed(x.agentKey) {
				t.Fatalf("after the revert: applied %s, marker %v, %d refused, listed %v; want the first applied, no marker and the record refused",
					x.appliedHash(), x.readmitting(), got, x.listed(x.agentKey))
			}
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(3, hash(first), x.withAgent(), "ops"))
			_, _, err = x.walk(b)
			must(t, err)
			if x.refused() != nil || !x.listed(x.agentKey) {
				t.Errorf("after the document forward: refused %q, listed %v; want the record admitted", x.refused(), x.listed(x.agentKey))
			}
		}},
		{"a crash after a document's record", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			x.crash = "recorded"
			_, _, err := x.apply(Options{}, x.doc(2, hash(first), x.withAgent(), "ops"))
			if !errors.As(err, new(errKilled)) {
				t.Fatalf("the run ended with %v; want it killed", err)
			}
			x.crash = ""
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			if x.refused() != nil || x.readmitting() || !x.listed(x.agentKey) {
				t.Errorf("after the next run: refused %q, marker %v, listed %v; want the record admitted and no marker", x.refused(), x.readmitting(), x.listed(x.agentKey))
			}
		}},
		{"a new record in the inbox beside the document", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			old := x.refuse(1, bundle.ErrScope)[0]
			in := x.record(bundle.KindRevokeAgent, bundle.Revocation{TS: 1_000, Add: bundle.NewList(bundle.Target{Key: line(x.agentKey)})}, x.read)
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), x.withAgent(), "ops"))
			b.put(wire.KindRevocation, in)
			got := x.trace()
			_, _, err := x.walk(b)
			must(t, err)
			if want := []string{"render", bundle.RecordID(in.Raw), "render", old, "render"}; !slices.Equal(*got, want) {
				t.Errorf("the run wrote and rendered %q; want %q", *got, want)
			}
		}},
		{"a readmission unfinished when the next document applies, beside a new record", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			old := x.refuse(1, bundle.ErrScope)[0]
			desk := signer(t, "agent desk").PublicKey()
			in := x.record(bundle.KindRevokeAgent, bundle.Revocation{TS: 1_000, Add: bundle.NewList(bundle.Target{Key: line(desk)})}, x.read)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			third := x.doc(3, hash(second), func(g *bundle.Grants) {
				x.withRead(g)
				agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "desk", Value: bundle.Agent{Keys: bundle.NewList(line(desk))}},
					bundle.Entry[bundle.Agent]{Name: "laptop", Value: bundle.Agent{Keys: bundle.NewList(line(x.agentKey))}})
				must(t, err)
				g.Agents = agents
			}, "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second, third)
			b.put(wire.KindRevocation, in)
			got := x.trace()
			_, _, err := x.walk(b)
			must(t, err)
			id := bundle.RecordID(in.Raw)
			if want := []string{"render", id, "render", old, "render", "render", id, "render"}; !slices.Equal(*got, want) || x.refused() != nil || !x.listed(desk) {
				t.Errorf("the run wrote and rendered %q, refused %q, listed %v; want %q, nothing refused and the desk's key revoked", *got, x.refused(), x.listed(desk), want)
			}
		}},
		{"a crash after the next document's record, with the readmission unfinished", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			b := newInbox(t)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b.put(wire.KindGrants, second)
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			x.crash = "recorded"
			x.countWrites(1)
			third := x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops")
			if _, _, err := x.apply(Options{}, third); !errors.As(err, new(errKilled)) {
				t.Fatalf("the run ended with %v; want it killed", err)
			}
			x.crash, x.writeFail = "", nil
			_, rep, err := x.walk(newInbox(t))
			must(t, err)
			said := 0
			for _, l := range rep.Dangers {
				if strings.Contains(l, "supersedes the readmission under document "+hash(second)) && strings.Contains(l, "a crash cut it short") {
					said++
				}
			}
			if said != 1 || x.appliedHash() != hash(third) || !x.listed(x.agentKey) {
				t.Errorf("dangers %q, applied %s, listed %v; want 1 line of the crash, the third applied and the record admitted under it",
					rep.Dangers, x.appliedHash(), x.listed(x.agentKey))
			}
		}},
		{"a crash after the next document's render, with the readmission unfinished and a record synced meanwhile", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			desk := signer(t, "agent desk").PublicKey()
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			third := x.doc(3, hash(second), func(g *bundle.Grants) {
				x.withRead(g)
				agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "desk", Value: bundle.Agent{Keys: bundle.NewList(line(desk))}},
					bundle.Entry[bundle.Agent]{Name: "laptop", Value: bundle.Agent{Keys: bundle.NewList(line(x.agentKey))}})
				must(t, err)
				g.Agents = agents
			}, "ops")
			x.crash, x.writeFail = "published", nil
			if _, _, err := x.apply(Options{}, third); !errors.As(err, new(errKilled)) {
				t.Fatalf("the run ended with %v; want it killed", err)
			}
			x.crash = ""
			in := x.record(bundle.KindRevokeAgent, bundle.Revocation{TS: 1_000, Add: bundle.NewList(bundle.Target{Key: line(desk)})}, x.read)
			b = newInbox(t)
			b.put(wire.KindRevocation, in)
			got := x.trace()
			_, rep, err := x.walk(b)
			must(t, err)
			id := bundle.RecordID(in.Raw)
			if want := []string{id, "render"}; !slices.Equal(*got, want) || len(rep.Dangers) != 0 || x.appliedHash() != hash(third) || !x.listed(desk) || !x.listed(x.agentKey) || x.readmitting() {
				t.Errorf("the run wrote and rendered %q, dangers %q, applied %s; want %q, no danger line, the third applied and both keys revoked",
					*got, rep.Dangers, x.appliedHash(), want)
			}
		}},
		{"a rollback that Revoke lands, with the readmission left open", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), x.withAgent(), "ops"))
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			x.writeFail, x.reloads = nil, []error{errSshd}
			rep, err := x.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
			if err != nil || !rep.RolledBack || x.refused() != nil || x.readmitting() || !x.listed(x.agentKey) {
				t.Errorf("the rollback: %v, done %v, refused %q, marker %v, listed %v; want it done, the record admitted and its key revoked",
					err, rep.RolledBack, x.refused(), x.readmitting(), x.listed(x.agentKey))
			}
		}},
		{"a readmission that fails, then the next document in the same run", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			third := x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second, third)
			x.countWrites(1)
			_, rep, err := x.walk(b)
			must(t, err)
			if said := linesWith(rep.Dangers, hash(second)); said != 1 || x.appliedHash() != hash(third) || !x.listed(x.agentKey) {
				t.Errorf("dangers %q, applied %s, listed %v; want 1 line of the superseded readmission, the third applied and the record admitted under it",
					rep.Dangers, x.appliedHash(), x.listed(x.agentKey))
			}
		}},
		{"a run that is RunBudget old after its first batch, then the next run", func(t *testing.T, x *readmission) {
			first, ids := x.flood(3 * verify.ReadmitBatch)
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), x.withAgent(), "ops"))
			judged := x.ageAtFirstWrite(RunBudget)
			_, rep, err := x.walk(b)
			must(t, err)
			after := x.marker()
			if *judged != verify.ReadmitBatch || after != ids[verify.ReadmitBatch-1] || linesWith(rep.Dangers, ErrRunBudget.Error()) != 1 {
				t.Errorf("after the first run: %d judged, marker after %s, dangers %q; want 1 batch, the marker after %s and 1 line of the budget",
					*judged, after, rep.Dangers, ids[verify.ReadmitBatch-1])
			}
			x.writeFail = nil
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			if x.refused() != nil || x.readmitting() || !x.listed(x.agentKey) {
				t.Errorf("after the next run: refused %q, marker %v, listed %v; want every record admitted and no marker", x.refused(), x.readmitting(), x.listed(x.agentKey))
			}
		}},
		{"a run that is RunBudget old before its readmission starts", func(t *testing.T, x *readmission) {
			first, ids := x.flood(3 * verify.ReadmitBatch)
			b := newInbox(t)
			b.put(wire.KindGrants, x.doc(2, hash(first), x.withAgent(), "ops"))
			judged := x.countWrites()
			x.onPoint = func(point string) {
				if point == "recorded" {
					x.clock = x.clock.Add(RunBudget)
				}
			}
			_, _, err := x.walk(b)
			must(t, err)
			if after := x.marker(); *judged != verify.ReadmitBatch || after != ids[verify.ReadmitBatch-1] {
				t.Errorf("%d judged, marker after %s; want 1 batch and the marker after %s", *judged, after, ids[verify.ReadmitBatch-1])
			}
		}},
		{"an owner's window that passes during the first batch", func(t *testing.T, x *readmission) {
			first, _ := x.flood(3 * verify.ReadmitBatch)
			judged := x.ageAtFirstWrite(2 * time.Minute)
			wider := x.doc(2, hash(first), x.withAgent(), "ops", "dev")
			_, rep, err := x.apply(Options{ConfirmWithin: time.Minute}, wider)
			must(t, err)
			if !slices.Equal(rep.Refused, []string{hash(wider)}) || *judged != verify.ReadmitBatch || x.appliedHash() != hash(first) {
				t.Errorf("refused %v, %d judged, applied %s; want the change reverted after 1 batch", rep.Refused, *judged, x.appliedHash())
			}
		}},
		{"a document behind a readmission that the budget cuts, then later runs", func(t *testing.T, x *readmission) {
			first, ids := x.flood(3 * verify.ReadmitBatch)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			third := x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops")
			b = newInbox(t)
			b.put(wire.KindGrants, third)
			cut := x.ageAtFirstWrite(RunBudget)
			_, rep, err := x.walk(b)
			must(t, err)
			after, h := x.marker(), x.held()
			if h.applied != hash(second) || h.staged || h.record || after != ids[verify.ReadmitBatch-1] || *cut != verify.ReadmitBatch || linesWith(rep.Dangers, "supersedes") != 0 {
				t.Errorf("after the cut: applied %s, host %+v, marker after %s, %d judged, dangers %q; want the second applied, nothing staged or armed, the marker after batch 1 and no supersede line",
					h.applied, h, after, *cut, rep.Dangers)
			}
			rest := x.countWrites()
			b = newInbox(t)
			b.put(wire.KindGrants, third)
			_, _, err = x.walk(b)
			must(t, err)
			if x.appliedHash() != hash(third) || *cut+*rest != len(ids) || x.refused() != nil || x.readmitting() {
				t.Errorf("after the next run: applied %s, %d judged in all, refused %q, marker %v; want the third applied and each of %d candidates judged once", x.appliedHash(), *cut+*rest, x.refused(), x.readmitting(), len(ids))
			}
		}},
		{"a document behind a readmission that has been unfinished for more than an hour, in a run that cuts it again", func(t *testing.T, x *readmission) {
			first, _ := x.flood(3 * verify.ReadmitBatch)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			x.ageAtFirstWrite(RunBudget)
			_, _, err := x.walk(b)
			must(t, err)
			third := x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops")
			b = newInbox(t)
			b.put(wire.KindGrants, third)
			x.clock = x.clock.Add(readmitDeferBound)
			judged := x.ageAtFirstWrite(RunBudget)
			_, rep, err := x.walk(b)
			must(t, err)
			if said := linesWith(rep.Dangers, "supersedes the readmission under document "+hash(second)); said != 1 || x.appliedHash() != hash(third) || *judged != verify.ReadmitBatch {
				t.Errorf("dangers %q, applied %s, %d judged; want 1 line of the superseded readmission, the third applied and only its own first batch judged",
					rep.Dangers, x.appliedHash(), *judged)
			}
		}},
		{"a render of the records ahead that fails before the readmission it precedes", func(t *testing.T, x *readmission) {
			first := x.begin(x.withRead)
			x.refuse(1, bundle.ErrScope)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			in := x.record(bundle.KindRevokeAgent, bundle.Revocation{TS: 1_000, Add: bundle.NewList(bundle.Target{Key: line(x.agentKey)})}, x.read)
			b = newInbox(t)
			b.put(wire.KindGrants, x.doc(3, hash(second), func(g *bundle.Grants) { x.withAgent()(g); g.Expires++ }, "ops"))
			b.put(wire.KindRevocation, in)
			x.writeFail, x.fail, x.onFail = nil, "file-written", func() { x.fail = "" }
			_, rep, err := x.walk(b)
			must(t, err)
			if got := linesWith(rep.Dangers, "not rendered before the readmission under document "+hash(second)); got != 1 || x.readmitting() || !x.listed(x.agentKey) {
				t.Errorf("dangers %q, marker %v, listed %v; want 1 line of the render, the readmission walked and finished and the agent's key revoked",
					rep.Dangers, x.readmitting(), x.listed(x.agentKey))
			}
		}},
		{"a widening whose swap a crash cuts, after its readmission failed", func(t *testing.T, x *readmission) {
			first, ids := x.flood(1)
			second := x.doc(2, hash(first), x.withAgent(), "ops")
			b := newInbox(t)
			b.put(wire.KindGrants, second)
			x.countWrites(1)
			_, _, err := x.walk(b)
			must(t, err)
			x.countWrites(1)
			x.crash = "published"
			if _, _, err := x.apply(Options{ConfirmWithin: time.Second}, x.doc(3, hash(second), x.withAgent(), "ops", "dev")); !errors.As(err, new(errKilled)) {
				t.Fatalf("the run ended with %v; want it killed", err)
			}
			x.crash, x.writeFail = "", nil
			x.clock = x.clock.Add(time.Minute)
			got := x.trace()
			_, _, err = x.walk(newInbox(t))
			must(t, err)
			walked := slices.DeleteFunc(slices.Clone(*got), func(s string) bool { return s == "render" })
			if len(walked) != 0 || x.appliedHash() != hash(second) || !slices.Equal(x.refused(), ids) || x.readmitting() {
				t.Errorf("the run wrote and rendered %q, applied %s, refused %q, marker %v; want no record judged, the second applied and the record still refused",
					*got, x.appliedHash(), x.refused(), x.readmitting())
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := &readmission{rig: newRig(t), read: signer(t, "read"), agentKey: signer(t, "agent laptop").PublicKey()}
			x.enrol()
			c.run(t, x)
		})
	}
}
