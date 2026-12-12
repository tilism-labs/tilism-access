package publish

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type carryWorld struct {
	*dropWorld
	mac  ssh.Signer
	lost ssh.Signer
}

func newCarryWorld(t *testing.T, withDocuments bool) *carryWorld {
	t.Helper()
	return newCarryWorldDropping(t, withDocuments, "")
}

func newKeptSignerCarryWorld(t *testing.T) *carryWorld {
	t.Helper()
	w := newCarryWorldDropping(t, true, "lost")
	signWithKeyFile(t, w.world)
	return w
}

func newCarryWorldDropping(t *testing.T, withDocuments bool, drop string) *carryWorld {
	t.Helper()
	dw := newDropWorldAt1(t)
	var lost ssh.Signer
	if drop != "" {
		lost = p256Signer(t)
		dw.phonePublishes(t, func(d *policydoc.Doc) {
			d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: lineOf(lost.PublicKey()), Label: drop, Kind: "software"})...)
		})
		dw.follow(t)
	}
	if withDocuments {
		p := dw.publisher()
		p.Republish = true
		dw.admin.In = strings.NewReader("y\n")
		if err := p.Publish(t.Context()); err != nil {
			t.Fatalf("the republish that gives web1 its first document: %v", err)
		}
	}
	head := dw.headDoc(t)
	device := drop
	for _, r := range readKeysSlice(head) {
		if r.Key == dw.kLine && drop == "" {
			device = r.Device
		}
	}
	dw.setState(t, func(s *keys.State) {
		if err := s.MarkRemoving(adminLine(head, device)); err != nil {
			t.Fatal(err)
		}
	})
	mac, err := ssh.NewSignerFromKey(signertest.PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	dw.admin.In = strings.NewReader("y\ny\n")
	return &carryWorld{dropWorld: dw, mac: mac, lost: lost}
}

func (w *world) carried(t *testing.T, change ...func(*Publisher)) (*carry, error) {
	t.Helper()
	c, err := w.compiled(t, change...)
	return c.carry, err
}

func (w *world) compiled(t *testing.T, change ...func(*Publisher)) (compiled, error) {
	t.Helper()
	p := w.publisher()
	for _, c := range change {
		c(&p)
	}
	var c compiled
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		pl, _, err := p.laterPlan(t.Context(), paths, service, s, nil, nil, nil)
		if err != nil {
			return err
		}
		c, err = pl.compile()
		return err
	})
	return c, err
}

func listedIDs(plan bundle.Plan) []string {
	ids := make([]string, 0, len(plan.Records))
	for _, r := range plan.Records {
		ids = append(ids, r.ID)
	}
	return ids
}

func (dw *dropWorld) ownerRecord(t *testing.T, retire []string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	e := dw.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, bundle.Revocation{
		Tenant: tenant, Role: "owner", Scope: "tenant", TS: uint64(len(dw.co.listed) + 1),
		Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)}), Retire: bundle.NewList(retire...),
	}, signers...)
	dw.co.listed = append(dw.co.listed, e)
	return e
}

func (dw *dropWorld) mixedNamespaces(t *testing.T, e *commonv1.Entry) *commonv1.Entry {
	t.Helper()
	sig, err := sshsig.Sign(p256Signer(t), bundle.NamespaceRevokeOwner, e.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	e.Sigs = append(e.Sigs, sig)
	return e
}

func TestTheCarryPassListsOnlyWhatADroppedKeySigned(t *testing.T) {
	t.Parallel()
	k := newCarryKeys(t)
	forged := func(t *testing.T) *commonv1.Entry {
		e := agentRecord(t, "", k.k)
		e.Object = agentRecord(t, "").GetObject()
		return e
	}
	ownerNamespace := func(t *testing.T) *commonv1.Entry {
		rev := bundle.Revocation{Tenant: tenant, Role: "agent", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}
		return signedRecord(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeOwner, rev, k.k)
	}
	tests := []struct {
		name    string
		record  func(t *testing.T) *commonv1.Entry
		listed  bool
		skipped int
	}{
		{"a record that the dropped read key signed", func(t *testing.T) *commonv1.Entry { return agentRecord(t, "", k.k) }, true, 0},
		{"a record that the dropped admin key signed", func(t *testing.T) *commonv1.Entry { return ownerRecordOf(t, nil, k.mac) }, true, 0},
		{"a signature that names the dropped read key over other bytes", forged, false, 0},
		{"a record that the dropped read key signed in the namespace of another role", ownerNamespace, false, 0},
		{"a record that the dropped read key and a key that stays signed", func(t *testing.T) *commonv1.Entry { return agentRecord(t, "", k.k, k.read) }, false, 0},
		{"a record of another tenant that the dropped read key signed", func(t *testing.T) *commonv1.Entry { return agentRecord(t, otherTenant, k.k) }, false, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			record := tc.record(t)
			pass, plan := passOver(t, signertest.JudgeVerifier(t), k.change, record)
			var want []string
			if tc.listed {
				want = []string{bundle.RecordID(record.GetObject())}
			}
			if got := listedIDs(plan); !slices.Equal(got, want) || pass.skipped != tc.skipped {
				t.Errorf("the carry lists %v and left out %d records, want %v and %d", got, pass.skipped, want, tc.skipped)
			}
		})
	}
}

func TestACarryEntryHoldsOnlyTheSignaturesThatVerify(t *testing.T) {
	t.Parallel()
	junk := func(t *testing.T, s ssh.Signer) []byte {
		t.Helper()
		sig, err := sshsig.Sign(s, bundle.NamespaceRevokeOwner, []byte("not the record"))
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	entry := func(e *commonv1.Entry, sigs ...[]byte) signer.Entry {
		return signer.Entry{Doc: e.GetObject(), Sigs: sigs}
	}
	tests := []struct {
		name    string
		records func(t *testing.T, w *carryWorld) []signer.Entry
	}{
		{"a listed record with a junk signature that names a kept admin key", func(t *testing.T, w *carryWorld) []signer.Entry {
			listed := w.ownerRecord(t, nil, w.mac)
			dropped := listed.Sigs[0]
			listed.Sigs = append(listed.Sigs, junk(t, w.phone))
			return []signer.Entry{entry(listed, dropped)}
		}},
		{"a listed record that the dropped key's FIDO twin signed before the key itself", func(t *testing.T, w *carryWorld) []signer.Entry {
			twin, err := sshsigtest.TwinOf(signertest.PrivateKey(), 0x01)
			if err != nil {
				t.Fatal(err)
			}
			listed := w.ownerRecord(t, nil, twin, w.mac)
			return []signer.Entry{entry(listed, listed.Sigs[1])}
		}},
		{"a retire's target that only keys outside both documents signed", func(t *testing.T, w *carryWorld) []signer.Entry {
			ed, _ := ed25519Signer(t)
			target := w.ownerRecord(t, nil, p256Signer(t), ed)
			if len(target.Sigs[1]) >= len(target.Sigs[0]) {
				t.Fatalf("the Ed25519 signature has %d bytes and the P-256 one %d, want it shorter", len(target.Sigs[1]), len(target.Sigs[0]))
			}
			listed := w.ownerRecord(t, []string{bundle.RecordID(target.GetObject())}, w.mac)
			return []signer.Entry{entry(listed, listed.Sigs...), entry(target, target.Sigs[1])}
		}},
		{"a retire's target with no signature that verifies", func(t *testing.T, w *carryWorld) []signer.Entry {
			target := w.ownerRecord(t, nil, w.phone)
			target.Sigs = [][]byte{junk(t, p256Signer(t))}
			listed := w.ownerRecord(t, []string{bundle.RecordID(target.GetObject())}, w.mac)
			return []signer.Entry{entry(listed, listed.Sigs...)}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newCarryWorld(t, false)
			want := tc.records(t, w)
			c, err := w.carried(t)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.requestEntries(); !reflect.DeepEqual(got, want) {
				t.Errorf("the request holds %d entries whose signatures have %v bytes, want %d with %v", len(got), sigSizes(got), len(want), sigSizes(want))
			}
		})
	}
}

func sigSizes(entries []signer.Entry) [][]int {
	sizes := make([][]int, len(entries))
	for i, e := range entries {
		for _, sig := range e.Sigs {
			sizes[i] = append(sizes[i], len(sig))
		}
	}
	return sizes
}

func TestTheCarryPassFilterGivesThePlanOfTheWholeList(t *testing.T) {
	t.Parallel()
	w := newCarryWorld(t, true)
	retired := w.record(t, "agent", "", w.k)
	named := w.record(t, "agent", "", w.read)
	w.ownerRecord(t, []string{bundle.RecordID(retired.GetObject()), bundle.RecordID(named.GetObject())}, w.phone)
	w.record(t, "agent", "", w.k)
	for range 20 {
		w.record(t, "agent", "", w.read)
	}
	c, err := w.carried(t)
	if err != nil {
		t.Fatal(err)
	}
	pass := newCarryPass(w.verifier, c.change)
	var all []bundle.Stored
	for _, e := range w.co.listed {
		ns, _ := namespaceOf(e)
		signers, err := verifiedSigners(t.Context(), w.verifier, e, ns, pass.keys[ns])
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, bundle.Stored{ID: bundle.RecordID(e.GetObject()), Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return e.GetObject(), nil }})
	}
	whole, err := bundle.PlanCarry(bundle.CarryInput{Change: c.change, Records: all, Servers: c.servers, Clock: w.admin.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.plan, whole) {
		t.Errorf("the plan over the kept records lists %v, and the plan over the whole list lists %v", listedIDs(c.plan), listedIDs(whole))
	}
	if len(c.records) != 4 {
		t.Errorf("the pass kept %d of the %d records, want the 4 that the plan reads", len(c.records), len(all))
	}
	if !keptHolds(t, w.paths.Owner, named) {
		t.Error("the record that only the carry's pass listed is not in the kept set")
	}
}

func TestTheCarryPassKeepsTheTargetOfARetireWhereverItSorts(t *testing.T) {
	t.Parallel()
	for _, below := range []bool{false, true} {
		name := map[bool]string{false: "a target that sorts above its retire", true: "a target that sorts below its retire"}[below]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCarryWorld(t, false)
			var retire, target *commonv1.Entry
			for {
				kept := len(w.co.listed)
				target = w.record(t, "agent", "", w.read)
				retire = w.ownerRecord(t, []string{bundle.RecordID(target.GetObject())}, w.mac)
				if (bundle.RecordID(target.GetObject()) < bundle.RecordID(retire.GetObject())) == below {
					break
				}
				w.co.listed = w.co.listed[:kept]
			}
			c, err := w.carried(t)
			if err != nil {
				t.Fatal(err)
			}
			listed := c.plan.Find(bundle.RecordID(retire.GetObject()))
			if listed == nil {
				t.Fatalf("the carry lists %v, want the owner record that holds the retire", listedIDs(c.plan))
			}
			if len(listed.Retires) != 1 || !listed.Retires[0].Served {
				t.Errorf("the record's retires are %+v, want 1 whose target is served", listed.Retires)
			}
		})
	}
}

func TestTheConfirmTextShowsWhatIsKeptAfterTheListing(t *testing.T) {
	t.Parallel()
	w := newCarryWorld(t, true)
	w.recordOf(t, "agent", names.ScopeTenant, bundle.Target{Key: w.botLine}, "", w.k)
	var shown strings.Builder
	w.admin.Err = &shown
	c, err := w.carried(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.plan.Records) != 1 || len(c.plan.Records[0].Entries) != 1 || !c.plan.Records[0].Entries[0].Carried {
		t.Fatalf("the plan is %+v, want 1 record with 1 entry that it carries", c.plan)
	}
	lines := slices.DeleteFunc(strings.Split(shown.String(), "\n"), func(line string) bool { return strings.HasPrefix(line, "Warning: the grant ") })
	if !strings.HasPrefix(lines[0], "This policy expires ") {
		t.Errorf("the owner reads\n%s\nwant the version line first", shown.String())
	}
	listing := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, "The dropped key's record ") })
	kept := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, "It keeps 1 revocation of ") })
	if listing < 1 || kept < listing {
		t.Errorf("the owner reads the record's listing at line %d and the count at line %d of\n%s\nwant the listing after the version line and the count after it", listing, kept, shown.String())
	}
}

func TestACarryServerIsJudgedByTheBaseUnderTheHeadsKeys(t *testing.T) {
	t.Parallel()
	w := newCarryWorld(t, true)
	record := w.record(t, "agent", "", w.k)
	c, err := w.carried(t)
	if err != nil {
		t.Fatal(err)
	}
	listed := c.plan.Find(bundle.RecordID(record.GetObject()))
	if listed == nil {
		t.Fatalf("the carry lists %v, want the record that the dropped key signed", listedIDs(c.plan))
	}
	if !slices.Equal(listed.Judged, []string{botServer}) {
		t.Errorf("the record is judged on %v and not on %v, want it judged on %s", listed.Judged, listed.Unjudged, botServer)
	}
}

func TestACarryBaseIsTheRunThatStep6Passes(t *testing.T) {
	t.Parallel()
	w := newCarryWorld(t, true)
	first, _ := w.co.chainAt(t, botServer, 0)
	outside, err := sshsig.Sign(p256Signer(t), bundle.NamespaceGrants, first.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		run  *commonv1.Entry
		want bool
	}{
		{"the run that the service holds", first, true},
		{"an owner document that no admin key of the head signed", &commonv1.Entry{Object: first.GetObject(), Sigs: [][]byte{outside}}, false},
		{"an owner document of another tenant that the head's keys signed", w.sibling(t, 0, func(g *bundle.Grants) { g.Tenant = w.otherTenant }), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base, err := carryBase(t.Context(), w.verifier, w.headDoc(t), []signer.Entry{{Doc: tc.run.GetObject(), Sigs: tc.run.GetSigs()}})
			if err != nil || (base != nil) != tc.want {
				t.Errorf("carryBase = %v, %v, want a base: %v", base, err, tc.want)
			}
		})
	}
}

func TestACarryThatCannotTrustTheListStopsBeforeTheOwnerIsAsked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		arrange func(t *testing.T, w *carryWorld) func(*Publisher)
		want    string
		is      error
	}{
		{"a signature check that can't run", func(t *testing.T, w *carryWorld) func(*Publisher) {
			w.record(t, "agent", "", w.k)
			return func(p *Publisher) { p.Verifier = noVerdict{p.Verifier, bundle.NamespaceRevokeAgent} }
		}, "nothing was signed", sshsig.ErrCannotVerify},
		{"an entry whose signatures name 2 namespaces", func(t *testing.T, w *carryWorld) func(*Publisher) {
			w.mixedNamespaces(t, w.record(t, "agent", "", w.k))
			return func(*Publisher) {}
		}, "more than 1 namespace", nil},
		{"an entry with an armor that does not read after one that does", func(t *testing.T, w *carryWorld) func(*Publisher) {
			e := w.record(t, "agent", "", w.k)
			e.Sigs = append(e.Sigs, []byte("not an armor"))
			return func(*Publisher) {}
		}, "does not read", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newCarryWorld(t, false)
			change := tc.arrange(t, w)
			answer := strings.NewReader("y\n")
			w.admin.In = answer
			_, err := w.carried(t, change)
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Errorf("the publish = %v, want an error that says %q (and wraps %v, when that is not nil)", err, tc.want, tc.is)
			}
			if answer.Len() != len("y\n") {
				t.Errorf("the owner was asked, and %d bytes of the answer are left, want all %d", answer.Len(), len("y\n"))
			}
		})
	}
}

// recordKinds copies the rule of bundle.kindOf, which pkg/bundle does not export, so a record namespace that is added to
// pkg/bundle fails here until recordKinds has its kind.
func TestRecordKindsHoldsEveryRecordNamespaceAndNoOther(t *testing.T) {
	t.Parallel()
	want := bundle.RecordNamespaces()
	for _, ns := range want {
		if _, ok := recordKinds[ns]; !ok {
			t.Errorf("recordKinds has no kind for the namespace %q, which bundle.RecordNamespaces returns", ns)
		}
	}
	for ns := range recordKinds {
		if !slices.Contains(want, ns) {
			t.Errorf("recordKinds has a kind for the namespace %q, which bundle.RecordNamespaces does not return", ns)
		}
	}
}

func TestACarryOverAListPastWhatAHostHoldsIsUnjudgedAndThePublishGoesOn(t *testing.T) {
	t.Parallel()
	w := newCarryWorld(t, false)
	w.record(t, "agent", "", w.k)
	w.record(t, "agent", "", w.k)
	c, err := w.carried(t, func(p *Publisher) { p.listCapOverride = 1 })
	if err != nil {
		t.Fatalf("the publish = %v, want it to go on", err)
	}
	if !errors.Is(c.unjudged, errListPastHostTotal) || len(c.plan.Records) != 0 || len(c.records) != 0 {
		t.Errorf("the carry = unjudged %v, %d listed and %d kept records, want unjudged by %v and no record", c.unjudged, len(c.plan.Records), len(c.records), errListPastHostTotal)
	}
}

func TestACarryPastItsLimitIsUnjudgedAndThePublishGoesOn(t *testing.T) {
	t.Parallel()
	change := newCarryKeys(t).change
	tests := []struct {
		name      string
		in        bundle.CarryInput
		unjudged  bool
		wantError bool
	}{
		{"more records than a coordinator stores", bundle.CarryInput{Change: change, Records: make([]bundle.Stored, 200_001)}, true, false},
		{"a change that drops no key", bundle.CarryInput{}, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, unjudged, err := planCarry(tc.in)
			if (unjudged != nil) != tc.unjudged || (err != nil) != tc.wantError {
				t.Errorf("planCarry = unjudged %v, error %v, want unjudged: %v and an error: %v", unjudged, err, tc.unjudged, tc.wantError)
			}
		})
	}
}

func TestAPublishThatDropsNoSigningKeyListsNoRecord(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		world func(t *testing.T) *world
		lists bool
	}{
		{"a publish that drops no key", func(t *testing.T) *world {
			w := newRevokeWorld(t)
			w.writePolicy(t, w.original+"break_glass: ["+emergencyKey(t)+"]\n")
			return w.world
		}, false},
		{"a publish that drops a read key", func(t *testing.T) *world { return newCarryWorld(t, false).world }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			var lists atomic.Int32
			count := func() { lists.Add(1) }
			w.co.onList.Store(&count)
			if _, err := w.carried(t); err != nil {
				t.Fatal(err)
			}
			if got := lists.Load(); (got > 0) != tc.lists {
				t.Errorf("the publish listed the records %d times, want it to list them: %v", got, tc.lists)
			}
		})
	}
}
