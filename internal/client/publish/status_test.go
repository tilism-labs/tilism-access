package publish

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (f *coordinatorFake) reportsAs(host string, edit func(*hostreport.AppliedReport)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reports == nil {
		f.reports = map[string]func(*hostreport.AppliedReport){}
	}
	f.reports[host] = edit
}

func (f *coordinatorFake) reportsUnderAnotherKey(t *testing.T, host string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, err := f.keyDocAt(host, f.now())
	if err != nil {
		t.Fatal(err)
	}
	f.hostKeys = map[string]*commonv1.Signed{host: doc}
	f.reportKeys[host], _ = ed25519Signer(t)
}

func (w *world) lists(recs ...*commonv1.Entry) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.listed = recs
}

func (w *world) holds(t *testing.T, host string, recs ...*commonv1.Entry) bundle.Set {
	t.Helper()
	w.co.mu.Lock()
	chain := w.co.chains[host]
	w.co.mu.Unlock()
	if len(chain) == 0 {
		t.Fatalf("the service holds no access rules of %s", host)
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, chain[len(chain)-1].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	g, _ := draft.DraftGrants()
	sts := make([]bundle.Stored, 0, len(recs))
	for _, e := range recs {
		ns, _ := namespaceOf(e)
		obj := e.GetObject()
		sts = append(sts, bundle.Stored{ID: bundle.RecordID(obj), Namespace: ns, Signers: []ssh.PublicKey{w.read.PublicKey(), w.phone.PublicKey(), w.narrowing.PublicKey()}, Load: func() ([]byte, error) { return obj, nil }})
	}
	set, err := bundle.DigestOf(g, storedSeq(sts), w.admin.Now())
	if err != nil {
		t.Fatal(err)
	}
	digest, n := set.Digest(), uint64(set.Len()) //nolint:gosec // G115: a count is not negative
	w.co.reportsAs(host, func(r *hostreport.AppliedReport) { r.Records, r.RecordsCount = digest, n })
	return set
}

func (w *world) statusOf(t *testing.T, hosts ...string) {
	t.Helper()
	if _, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: hosts}); err != nil {
		t.Fatalf("the earlier status: %v", err)
	}
}

func (w *world) statusLine(t *testing.T, host string, hosts ...string) ServerLine {
	t.Helper()
	st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: hosts})
	if err != nil {
		t.Fatalf("the earlier status: %v", err)
	}
	for _, line := range st.Servers {
		if line.Name == host {
			return line
		}
	}
	t.Fatalf("the earlier status has no line of %s", host)
	return ServerLine{}
}

func (w *world) revokesAgent(t *testing.T, stopsEarly bool) []*commonv1.Entry {
	t.Helper()
	if _, err := w.publishFile(t, serversChanged+withAnAgent(t)); err != nil {
		t.Fatal(err)
	}
	w.co.endless.Store(stopsEarly)
	w.admin.In = strings.NewReader("y\n")
	err := w.publisher().RevokeAgent(t.Context(), "bot")
	w.co.endless.Store(false)
	if err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.listed = append(w.co.listed, w.co.posted...)
	return slices.Clone(w.co.posted)
}

func (w *world) hidesFromTenant(e *commonv1.Entry) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.hides = map[string][]string{"": {bundle.RecordID(e.GetObject())}}
}

func keptHolds(t *testing.T, owner string, e *commonv1.Entry) bool {
	t.Helper()
	set, err := kept.Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	_, ok := set.Get(bundle.RecordID(e.GetObject()))
	return ok
}

var worldServers = []string{"web1", "web2"}

func (w *world) fillsPool(t *testing.T, ns string, key ssh.PublicKey) {
	t.Helper()
	w.keepsUntilFull(t, func(i int) kept.Record {
		obj := fmt.Appendf(nil, "web2's record %d", i)
		return kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeServerPrefix + "web2", Namespace: ns, Keys: []string{lineOf(key)}, Object: obj}
	})
}

func (w *world) overMarked(t *testing.T) {
	t.Helper()
	w.keepsUntilFull(t, func(i int) kept.Record {
		id := bundle.RecordID(fmt.Appendf(nil, "narrowing record %d", i))
		return kept.Record{ID: id, Scope: names.ScopeServerPrefix + "web1", Namespace: bundle.NamespaceRevokeNarrowing, Keys: []string{lineOf(w.narrowing.PublicKey())}, Full: true}
	})
}

func (w *world) keepsUntilFull(t *testing.T, record func(i int) kept.Record) {
	t.Helper()
	set, err := kept.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	fillUntilFull(set, record)
	if err := kept.Save(w.paths.Owner, set); err != nil {
		t.Fatal(err)
	}
}

func fillUntilFull(set *kept.Set, record func(i int) kept.Record) {
	for i := 0; ; i++ {
		r := record(i)
		if !set.Put(r, worldServers) {
			if r.Whole() {
				set.Drop(r.ID)
			}
			return
		}
	}
}

func bigRevocation(t *testing.T, kind bundle.Kind, scope string, ts uint64, entry func(j int) bundle.Target) (bundle.Revocation, []byte) {
	t.Helper()
	role := map[bundle.Kind]string{bundle.KindRevokeOwner: "owner", bundle.KindRevokeNarrowing: "narrowing", bundle.KindRevokeAgent: "agent"}[kind]
	draft := func(n int) (bundle.Revocation, []byte) {
		targets := make([]bundle.Target, n)
		for j := range targets {
			targets[j] = entry(j)
		}
		rev := bundle.Revocation{Tenant: tenant, Role: role, Scope: scope, TS: ts, Add: bundle.NewList(targets...)}
		_, msg, err := bundle.NewRevocationDraft(kind, rev)
		if err != nil {
			t.Fatal(err)
		}
		return rev, msg
	}
	_, one := draft(1)
	_, two := draft(2)
	return draft(1 + (commonv1.MaxRecordObject-len(one))/(len(two)-len(one)))
}

func bigRecords(t *testing.T, kind bundle.Kind, ns, scope string, n int, signer ssh.Signer) []*commonv1.Entry {
	t.Helper()
	ca := keyLineOf(t)
	out := make([]*commonv1.Entry, n)
	for i := range out {
		rev, _ := bigRevocation(t, kind, scope, 1, func(j int) bundle.Target { return bundle.Target{CA: ca, ID: fmt.Sprintf("big-%06d-%03d", i, j)} })
		out[i] = signedRecord(t, kind, ns, rev, signer)
	}
	return out
}

func (w *world) narrowingFlood(t *testing.T, scope string, n int) []*commonv1.Entry {
	t.Helper()
	return bigRecords(t, bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, scope, n, w.narrowing)
}

func (w *world) limitedFlood(t *testing.T, scope string, n int) []*commonv1.Entry {
	t.Helper()
	ca, until := keyLineOf(t), w.admin.Now().Add(time.Hour).Unix()
	out := make([]*commonv1.Entry, n)
	for i := range out {
		rev, _ := bigRevocation(t, bundle.KindRevokeNarrowing, scope, 1, func(j int) bundle.Target {
			return bundle.Target{CA: ca, ID: fmt.Sprintf("turn-%d-%03d-%06d", until, i, j), NotAfter: until}
		})
		out[i] = signedRecord(t, bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, rev, w.narrowing)
	}
	return out
}

func (w *world) quorumRecordAbove(t *testing.T, flood []*commonv1.Entry) *commonv1.Entry {
	t.Helper()
	highest := ""
	for _, e := range flood {
		highest = max(highest, bundle.RecordID(e.GetObject()))
	}
	var keys []bundle.Target
	key := func(j int) bundle.Target {
		for len(keys) <= j {
			keys = append(keys, bundle.Target{Key: keyLineOf(t)})
		}
		return keys[j]
	}
	for ts := uint64(1); ; ts++ {
		if rev, msg := bigRevocation(t, bundle.KindRevokeOwner, names.ScopeTenant, ts, key); bundle.RecordID(msg) > highest {
			if len(msg) < len(flood[0].GetObject()) {
				t.Fatalf("the quorum's record is %d bytes, under the %d of a flood record", len(msg), len(flood[0].GetObject()))
			}
			return signedRecord(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, w.phone)
		}
	}
}

func (w *world) narrowingAbove(t *testing.T, flood []*commonv1.Entry) *commonv1.Entry {
	t.Helper()
	highest := ""
	for _, e := range flood {
		highest = max(highest, bundle.RecordID(e.GetObject()))
	}
	ca := keyLineOf(t)
	entry := func(j int) bundle.Target { return bundle.Target{CA: ca, ID: fmt.Sprintf("above-%06d", j)} }
	for ts := uint64(1); ; ts++ {
		if rev, msg := bigRevocation(t, bundle.KindRevokeNarrowing, names.ScopeTenant, ts, entry); bundle.RecordID(msg) > highest {
			return signedRecord(t, bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, rev, w.narrowing)
		}
	}
}

func (w *world) limitedRecord(t *testing.T, scope string) *commonv1.Entry {
	t.Helper()
	rev := bundle.Revocation{
		Tenant: tenant, Role: "agent", Scope: scope, TS: 1,
		Add: bundle.NewList(bundle.Target{CA: keyLineOf(t), ID: "bot", NotAfter: w.admin.Now().Add(time.Hour).Unix()}),
	}
	return signedRecord(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, w.read)
}

func (w *world) marksAhead(host string, d time.Duration) {
	w.co.reportsAs(host, func(r *hostreport.AppliedReport) { r.TimeMark = r.TS + uint64(d/time.Second) }) //nolint:gosec // G115: d is positive
}

func (w *world) onList(change func()) { w.co.onList.Store(&change) }

func (w *world) rebuilds(host string) {
	w.later(time.Hour)
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	delete(w.co.reportKeys, host)
	delete(w.co.hostKeys, host)
}

func (w *world) listsInPages(page int, anyScope bool) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.page, w.co.anyScope = page, anyScope
}

func (w *world) listsApart(page int, lists map[string][]*commonv1.Entry) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	var all []*commonv1.Entry
	for _, l := range lists {
		all = append(all, l...)
	}
	w.co.listed, w.co.page, w.co.anyScope, w.co.hides = all, page, true, map[string][]string{}
	for server, l := range lists {
		for _, e := range all {
			if !slices.Contains(l, e) {
				w.co.hides[server] = append(w.co.hides[server], bundle.RecordID(e.GetObject()))
			}
		}
	}
}

func copyIn(t *testing.T, e *commonv1.Entry, ns string, signer ssh.Signer) *commonv1.Entry {
	t.Helper()
	sig, err := sshsig.Sign(signer, ns, e.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Entry{Object: e.GetObject(), Sigs: [][]byte{sig}}
}

func (w *world) keptAlsoVerified(t *testing.T, e *commonv1.Entry, key ssh.PublicKey) {
	t.Helper()
	set, err := kept.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := set.Get(bundle.RecordID(e.GetObject()))
	if !ok || !r.Whole() {
		t.Fatalf("the kept set holds the record whole %v, want it whole", ok)
	}
	r.Keys = append(r.Keys, lineOf(key))
	set.Put(r, worldServers)
	if err := kept.Save(w.paths.Owner, set); err != nil {
		t.Fatal(err)
	}
}

func (f *coordinatorFake) ListActivity(ctx context.Context, req *ownerv1.ListActivityRequest) (*ownerv1.ListActivityResponse, error) {
	if page := f.activity.Load(); page != nil {
		return page, nil
	}
	return f.UnimplementedOwnerServiceHandler.ListActivity(ctx, req)
}

func statusWorld(t *testing.T) *world {
	t.Helper()
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("the first documents: %v", err)
	}
	if err := machine.SetState(w.paths.Mode, machine.Owner, machine.Done); err != nil {
		t.Fatal(err)
	}
	return w
}

func refusesLoginRemoval(t *testing.T, w *world, edit func(r *hostreport.AppliedReport, rejected hostreport.Rejection)) {
	t.Helper()
	gives := serversFile + "grants:\n  - {who: owner, as: deploy, on: web1}\n"
	for _, file := range []string{gives, serversFile} {
		if _, err := w.publishFile(t, file); err != nil {
			t.Fatal(err)
		}
	}
	var change func(*hostreport.AppliedReport)
	if edit != nil {
		rejected := w.co.rejection(t, "web1", 2)
		rejected.Text = "useradd failed"
		change = func(r *hostreport.AppliedReport) { edit(r, rejected) }
	}
	w.co.hostRuns(t, "web1", 1, change)
}

func refused(r *hostreport.AppliedReport, rejected hostreport.Rejection) { r.Rejected = rejected }
func undid(r *hostreport.AppliedReport, rejected hostreport.Rejection) {
	r.Rejected, r.RolledBack = rejected, true
}

func older(d time.Duration) func(*hostreport.AppliedReport) {
	return func(r *hostreport.AppliedReport) {
		r.TS -= uint64(d / time.Second) //nolint:gosec // G115: d is positive
		r.TimeMark = r.TS
	}
}

func TestStatusLines(t *testing.T) {
	t.Parallel()
	other := bundle.RecordID([]byte("another document"))
	tests := []struct {
		name                   string
		state                  State
		prepare                func(t *testing.T, w *world)
		hosts                  []string
		applied, expected, pin string
		looks                  []string
		absent                 string
		info                   []string
	}{
		{name: "a fresh verified report at the expected hash, from a pin that vouches", state: StateCurrent, applied: "version 1", expected: "1", pin: "known-hosts"},
		{name: "a report that the key document's key did not sign", state: StateUnverifiable, prepare: func(t *testing.T, w *world) { w.co.reportsUnderAnotherKey(t, "web1") },
			applied: "unknown", looks: []string{"unverifiable: it is not signed by a key that is trusted for it"}},
		{name: "a report 1 s older than the age bound", state: StateStale, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", older(enrol.MaxReportAge+time.Second))
		}, applied: "version 1", looks: []string{"not reporting since"}},
		{name: "a report dated further ahead than the clock window", state: StateClockAhead, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) {
				r.TS += uint64(hostreport.ClockWindow/time.Second) + 1
				r.TimeMark = r.TS
			})
		}, applied: "version 1", looks: []string{"its clock is ahead"}},
		{name: "a fresh report at the expected hash, from a first-use pin (F82)", state: StateUnconfirmed, prepare: func(t *testing.T, w *world) {
			store := w.hostStore(t)
			record := store["web1"]
			record.Pin, record.HostCert = hosts.PinFirstUse, ""
			store["web1"] = record
			w.saveStore(t, store)
		}, applied: "version 1", expected: "1", pin: "first-use", looks: []string{"the pin is first-use", "does not count as applied"}},
		{name: "a fresh report at the expected hash, for a host that this device holds no record of", state: StateUnconfirmed, hosts: []string{"web2"},
			applied: "version 1", expected: "1", pin: "no pin on this device", looks: []string{"holds no record of web2", "tilism host add web2"}},
		{name: "a served document that ties to an older policy than the head", state: StateWaiting, prepare: func(t *testing.T, w *world) {
			w.later(time.Hour)
			stored := func() error { return errors.New("the answer is lost") }
			w.co.afterStore.Store(&stored)
			if _, err := w.publishFile(t, serversChanged); err == nil {
				t.Fatal("the publish whose answer was lost succeeded")
			}
			w.co.afterStore.Store(nil)
		}, applied: "version 1", expected: "unknown", looks: []string{"a removal in this policy has not reached web1"}},
		{name: "a service that withholds the newest document while the host reports the one before it", state: StateBehind, prepare: func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.co.hostRuns(t, "web1", 0, nil)
		}, applied: "version 1", expected: "2", looks: []string{"below the expected version 2"}},
		{name: "a report that is both stale and behind is stale, the first state that holds", state: StateStale, prepare: func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.co.hostRuns(t, "web1", 0, older(enrol.MaxReportAge+time.Second))
		}, applied: "version 1", expected: "2", looks: []string{"not reporting since", "below the expected version 2"}},
		{name: "a host that runs a document above the version that the service serves", state: StateAhead, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.Hash, r.Version = other, 9 })
		}, applied: "version 9", expected: "1", looks: []string{"above the version 1 that the service serves"}, info: []string{"does not give the access rules that its report names", "not caught up"}},
		{name: "a host that runs another document at the expected version", state: StateOtherDocument, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.Hash = other })
		}, applied: "version 1", expected: "1", looks: []string{"another document at version 1"}, info: []string{"does not give the access rules that its report names", "not caught up"}},
		{name: "a host that applied nothing", state: StateBehind, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.Hash, r.Version = "", 0 })
		}, applied: "nothing", expected: "1", looks: []string{"has applied no access rules"}, info: []string{"applied no access rules to count them by", "not caught up"}},
		{name: "a host that reverted the document that it refused", state: StateBehind, prepare: func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			rejected := w.co.rejection(t, "web1", 1)
			rejected.Text = "sshd -t refused it"
			w.co.hostRuns(t, "web1", 0, func(r *hostreport.AppliedReport) { r.RolledBack, r.Rejected = true, rejected })
		}, applied: "version 1", expected: "2", looks: []string{`refused or undid version 2: "sshd -t refused it"`}},
		{name: "a host that undid the document that takes a login away, and still runs the one that gives it", state: StateBehind, prepare: func(t *testing.T, w *world) {
			refusesLoginRemoval(t, w, undid)
		}, applied: "version 2", expected: "3", looks: []string{
			`refused or undid version 3: "useradd failed"`,
			`still runs version 2, which still gives what you removed, listed below. Fix the cause and publish again`,
			`still gives what you removed: the admin login "deploy@web1"`,
		}},
		{name: "a host behind a removal whose report names no refused document", state: StateBehind, prepare: func(t *testing.T, w *world) {
			refusesLoginRemoval(t, w, nil)
		}, applied: "version 2", expected: "3", looks: []string{"below the expected version 3"}, absent: "still gives"},
		{name: "a refusing host whose report is stale, which may be a replay", state: StateStale, prepare: func(t *testing.T, w *world) {
			refusesLoginRemoval(t, w, func(r *hostreport.AppliedReport, rejected hostreport.Rejection) {
				refused(r, rejected)
				older(enrol.MaxReportAge + time.Second)(r)
			})
		}, applied: "version 2", expected: "3", looks: []string{"not reporting since"}, absent: "you removed"},
		{name: "a refusing host that runs a document above the version that the service serves", state: StateAhead, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) {
				r.Hash, r.Version, r.Rejected = other, 9, hostreport.Rejection{Hash: bundle.RecordID([]byte("a refused document")), Version: 10}
			})
		}, applied: "version 9", expected: "1", looks: []string{"above the version 1 that the service serves"}, absent: "you removed", info: []string{"does not give the access rules that its report names", "not caught up"}},
		{name: "a refusing host whose applied document the service serves under another key's signature", state: StateBehind, prepare: func(t *testing.T, w *world) {
			refusesLoginRemoval(t, w, refused)
			entry, hash := w.co.chainAt(t, "web1", 1)
			stranger, _ := ed25519Signer(t)
			sig, err := sshsig.Sign(stranger, bundle.NamespaceGrants, entry.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			w.co.mu.Lock()
			defer w.co.mu.Unlock()
			w.co.insteadOf = map[string]*commonv1.Entry{hash: {Object: entry.GetObject(), Sigs: [][]byte{sig}}}
		}, applied: "version 2", expected: "3", looks: []string{`refused version 3 with "useradd failed" and still runs version 2, and what it still gives that you removed can't be shown, because it does not verify under your keys`}, absent: "still gives what you removed"},
		{name: "a notice of the host's own", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) {
				r.Refused = bundle.NewList(hostreport.Refusal{Kind: "render", Subject: "deploy", Text: "a grant is left out"})
			})
		}, looks: []string{`notice "render" "deploy": "a grant is left out"`}},
		{name: "a host whose platform cannot deny the network and says nothing else", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) {
				r.Refused = bundle.NewList(hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: "the kernel cannot deny it"})
			})
		}, info: []string{`notice "network-denial-residual": "the kernel cannot deny it"`}},
		{name: "a host with the residual and a fault of the same prefix", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) {
				r.Refused = bundle.NewList(
					hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: "the kernel cannot deny it"},
					hostreport.Refusal{Kind: "network-denial-off", Text: "the sandbox did not hold"})
			})
		}, looks: []string{`notice "network-denial-off": "the sandbox did not hold"`}, info: []string{"network-denial-residual"}},
		{name: "a host that dropped its routine lines at the expiry", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.Expired = true })
		}, looks: []string{"its access rules expired"}},
		{name: "a host that dropped the routine CA line for want of a verified sync", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.RoutineDropped = true })
		}, looks: []string{"dropped the routine CA line"}},
		{name: "a host that runs the expected document after it undid an older one", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.co.rolledBack(t, "web1", 1, 0)
		}, applied: "version 2", expected: "2", looks: []string{"refused or undid version 1"}},
		{name: "a service that holds no report", state: StateNoReport, prepare: func(t *testing.T, w *world) { w.co.reportsAs("web1", nil) },
			applied: "unknown", looks: []string{"never reported"}},
		{name: "a service that holds no key document", state: StateNotEnrolled, prepare: func(t *testing.T, w *world) {
			w.co.mu.Lock()
			defer w.co.mu.Unlock()
			w.co.hostKeys = map[string]*commonv1.Signed{"web1": nil}
		}, applied: "unknown", looks: []string{"never enrolled at the coordination service"}},
		{name: "a failed read whose message holds a terminal escape", state: StateUnreadable, prepare: func(t *testing.T, w *world) {
			says := "boom \x1b[31mred"
			w.co.reportSays.Store(&says)
		}, applied: "unknown", looks: []string{"could not be read", `\\x1b[31m`}},
		{name: "a host that the head does not name", hosts: []string{"web9"}, applied: "unknown", expected: "unknown", looks: []string{"not a server of the policy (version 2)"}},
		{name: "a record that flickers out of 1 list while the host still holds it", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r1, r2 := agentRecord(t, "", w.read), agentRecord(t, "", w.read)
			w.lists(r1, r2)
			w.holds(t, "web1", r1, r2)
			w.statusOf(t, "web1")
			w.lists(r1)
		}, looks: []string{"withholds the record"}},
		{name: "a record of the tenant that another server's list showed and this server's list lacks", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.co.mu.Lock()
			w.co.hides = map[string][]string{"web1": {bundle.RecordID(r.GetObject())}}
			w.co.mu.Unlock()
			w.statusOf(t, "web2")
		}, looks: []string{"withholds the record"}, info: []string{"not caught up"}},
		{name: "a retired record that a later list drops after a run that passed without it", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			target := agentRecord(t, "", w.read)
			retire := ownerRecordOf(t, []string{bundle.RecordID(target.GetObject())}, w.phone)
			w.lists(target, retire)
			if set := w.holds(t, "web1", target, retire); !slices.Contains(slices.Collect(set.Retired()), bundle.RecordID(target.GetObject())) {
				t.Fatal("the retire does not act on its target, so the host's digest holds it")
			}
			w.statusOf(t, "web1")
			w.lists(retire)
		}, looks: []string{"withholds the record"}},
		{name: "a list that can't be read 405 s after the host fell behind", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.lists(agentRecord(t, "", w.read))
			w.statusOf(t, "web1")
			w.later(behindShown)
			w.co.listFails.Store(true)
		}, looks: []string{"stayed behind the records that you have seen for 6m"}, info: []string{"can't be checked"}},
		{name: "a host that stays behind for 405 s while it moves to the next access rules", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.lists(agentRecord(t, "", w.read))
			w.statusOf(t, "web1")
			w.later(behindShown)
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
		}, applied: "version 2", expected: "2", looks: []string{"stayed behind"}},
		{name: "a narrowing flood of web1's scope past web1's room, with a quorum's record that a later list lacks", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			flood := w.narrowingFlood(t, names.ScopeServerPrefix+"web1", 31)
			r := w.quorumRecordAbove(t, flood)
			w.listsInPages(5, false)
			w.lists(append(flood, r)...)
			w.holds(t, "web2", r)
			if web2 := w.statusLine(t, "web2", "web1", "web2"); len(web2.Info) != 0 || strings.Contains(strings.Join(web2.Look, "\n"), "lists more") {
				t.Fatalf("web2 has the looks %q and the info %q, want it to pass", web2.Look, web2.Info)
			}
			w.lists(flood...)
		}, looks: []string{"withholds the record", "lists more narrowing records for it than it may hold"}, info: []string{"not caught up"}},
		{name: "a narrowing flood within each server's room and past the narrowing pool, which is no finding, then a quorum's record and a post of the owner's", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			servers := []string{"web1", "web2", "web3", "web4"}
			if _, err := w.publishFile(t, "hosts: {web1: {}, web2: {}, web3: {}, web4: {}}\nroutine_sync_hours: 24\n"); err != nil {
				t.Fatal(err)
			}
			lists := map[string][]*commonv1.Entry{}
			var all []*commonv1.Entry
			for _, host := range servers {
				lists[host] = w.narrowingFlood(t, names.ScopeServerPrefix+host, 30)
				all = append(all, lists[host]...)
			}
			w.listsInPages(5, false)
			w.lists(all...)
			for _, host := range servers {
				w.holds(t, host, lists[host]...)
			}
			if web4 := w.statusLine(t, "web4", servers...); strings.Contains(strings.Join(web4.Look, "\n"), "lists more") ||
				!slices.Contains(web4.Info, "its records can't be checked, because the coordination service lists more narrowing records than this device keeps, until a policy rotates or drops the narrowing key or every host's mark spends them") {
				t.Fatalf("web4 has the looks %q and the info %q, want no finding and the narrowing pool's information", web4.Look, web4.Info)
			}
			quorum, post := w.quorumRecordAbove(t, all), ownerRecordOf(t, nil, w.phone)
			if err := held.KeepRecord(w.paths.Owner, post); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, "hosts: {web1: {}, web2: {}, web3: {}, web4: {}}\nroutine_sync_hours: 24\nroles:\n  deploy: {account: deploy}\n"); err != nil {
				t.Fatal(err)
			}
			set, err := kept.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := set.Get(bundle.RecordID(post.GetObject())); !ok || !got.Whole() || !got.Posted {
				t.Fatalf("the kept set holds the owner's post as %+v, kept %v, want it whole", got, ok)
			}
			w.lists(append(all, quorum, post)...)
			w.holds(t, "web1", append(lists["web1"], quorum, post)...)
		}, applied: "version 3", expected: "3"},
		{name: "a tenant's narrowing records at the coordinator's bound, then 10 days of turnover before the next run", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			servers := []string{"web1", "web2", "web3", "web4"}
			if _, err := w.publishFile(t, "hosts: {web1: {}, web2: {}, web3: {}, web4: {}}\nroutine_sync_hours: 24\n"); err != nil {
				t.Fatal(err)
			}
			turnover := func() map[string][]*commonv1.Entry {
				lists, all := map[string][]*commonv1.Entry{}, []*commonv1.Entry{}
				for _, host := range servers {
					lists[host] = w.limitedFlood(t, names.ScopeServerPrefix+host, 12)
					all = append(all, lists[host]...)
				}
				if size := len(all) * len(all[0].GetObject()); size > kept.TenantNarrowingBytes {
					t.Fatalf("the tenant's narrowing records take %d bytes, past the coordinator's bound of %d", size, kept.TenantNarrowingBytes)
				}
				w.listsInPages(5, false)
				w.lists(all...)
				for _, host := range servers {
					w.holds(t, host, lists[host]...)
				}
				return lists
			}
			turnover()
			w.statusOf(t, servers...)
			w.later(10 * 24 * time.Hour)
			lists := turnover()
			st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: servers})
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range st.Servers {
				if strings.Contains(strings.Join(line.Look, "\n"), "lists more") || len(line.Info) != 0 {
					t.Errorf("%s has the looks %q and the info %q after the turnover, want its records to pass", line.Name, line.Look, line.Info)
				}
			}
			w.holds(t, "web1", lists["web1"]...)
		}, applied: "version 2", expected: "2"},
		{name: "a time-limited agent record past the agent pool, which is no finding, once the host reports a mark that spends it", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.fillsPool(t, bundle.NamespaceRevokeAgent, w.read.PublicKey())
			w.lists(w.limitedRecord(t, names.ScopeServerPrefix+"web1"))
			if web1 := w.statusLine(t, "web1", "web1"); len(web1.Look) != 0 || !strings.Contains(strings.Join(web1.Info, "\n"), "because the agent records that you have seen fill the room") {
				t.Fatalf("web1 has the looks %q and the info %q, want no finding and the agent pool's information", web1.Look, web1.Info)
			}
			w.marksAhead("web1", 8*24*time.Hour)
			w.statusOf(t, "web1")
			w.lists()
		}},
		{name: "a narrowing over mark through an honest run, which is no finding, then a head that rotates the narrowing key", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.overMarked(t)
			if web1 := w.statusLine(t, "web1", "web1"); strings.Contains(strings.Join(web1.Look, "\n"), "lists more") ||
				!slices.Contains(web1.Info, "its records can't be checked, because the coordination service lists more narrowing records than this device keeps, until a policy rotates or drops the narrowing key") ||
				!strings.Contains(strings.Join(web1.Info, "\n"), "not caught up") {
				t.Fatalf("web1 has the looks %q and the info %q after an honest run, want the over mark's information, no finding and no pass", web1.Look, web1.Info)
			}
			var narrowing string
			w.narrowing, narrowing = ed25519Signer(t)
			keys := w.co.coordKeys.Load()
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: keys.GetSyncKeys(), NarrowingKey: &narrowing})
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatal(err)
			}
			w.statusOf(t, "web1")
		}, applied: "version 2", expected: "2"},
		{name: "a time-limited record that a later list lacks, of a host rebuilt under its name after its old key reported a mark 60 days ahead", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.marksAhead("web1", 60*24*time.Hour)
			w.statusOf(t, "web1")
			w.rebuilds("web1")
			r := w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.lists()
		}, looks: []string{"withholds the record"}},
		{name: "a time-limited record that the tenant's whole list showed and a later list lacks, of a host rebuilt after its old key reported a mark 60 days ahead, whose list failed in the run after the rebuild", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.marksAhead("web1", 60*24*time.Hour)
			w.statusOf(t, "web1")
			w.rebuilds("web1")
			r := w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			w.lists(r)
			posted := w.revokesAgent(t, false)
			w.holds(t, "web1", append(posted, r)...)
			w.co.listFails.Store(true)
			w.statusOf(t, "web1")
			w.co.listFails.Store(false)
			w.lists(posted...)
		}, looks: []string{"withholds the record"}},
		{name: "a time-limited record of a host rebuilt under its name while a key revoke of an admin key is marked, whose new key reports a mark 60 days ahead", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			r := w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.rebuilds("web1")
			w.marksAhead("web1", 60*24*time.Hour)
			marked := w.state(t)
			marked.Removing = []string{lineOf(w.phone.PublicKey())}
			if err := keys.Save(w.paths.Owner, marked); err != nil {
				t.Fatal(err)
			}
			w.statusOf(t, "web1")
			if !keptHolds(t, w.paths.Owner, r) {
				t.Fatal("the mark under a key document that the keep's guard did not keep pruned the record")
			}
			unmarked := w.state(t)
			unmarked.Removing = nil
			if err := keys.Save(w.paths.Owner, unmarked); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the lists of 4 servers in 1 run of 110 narrowing records of 64 KiB each for a server that the head does not name, the last before a narrowing record of the tenant", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			servers := []string{"web1", "web2", "web3", "web4"}
			if _, err := w.publishFile(t, "hosts: {web1: {}, web2: {}, web3: {}, web4: {}}\nroutine_sync_hours: 24\n"); err != nil {
				t.Fatal(err)
			}
			flood := w.narrowingFlood(t, names.ScopeServerPrefix+"ghost", 110*len(servers))
			if size := len(flood[0].GetObject()); size < commonv1.MaxRecordObject-1<<10 {
				t.Fatalf("a flood record is %d bytes, want about the %d that a record holds", size, commonv1.MaxRecordObject)
			}
			r := w.narrowingAbove(t, flood)
			lists := map[string][]*commonv1.Entry{}
			for i, batch := range slices.Collect(slices.Chunk(flood, 110)) {
				lists[servers[i]] = batch
			}
			lists["web4"] = append(lists["web4"], r)
			w.listsApart(5, lists)
			st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: servers})
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range st.Servers {
				if said := strings.Join(line.Info, "\n"); strings.Contains(said, "can't be checked") {
					t.Errorf("%s says %q, want it checked", line.Name, said)
				}
			}
			set, err := kept.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := set.Get(bundle.RecordID(r.GetObject())); !ok || !got.Whole() || set.Len() != 1 {
				t.Fatalf("the kept set holds %d records and the tenant's as %+v, kept %v, want only the tenant's, whole", set.Len(), got, ok)
			}
			for _, host := range servers {
				if evidence, full := set.PastRoom(host); len(evidence)+len(full) != 0 {
					t.Fatalf("%s is past the rooms of %v and %v, want no host past one", host, evidence, full)
				}
			}
			w.listsApart(0, nil)
			w.lists(r)
			w.holds(t, "web1", r)
		}},
		{name: "a list of 1 agent record of web1's scope past the agent role's safety net room, which web1 does not keep and does not pass without", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			_, records, _ := bundle.SafetyNetRoom("agent")
			flood := make([]*commonv1.Entry, records+1)
			for i := range flood {
				flood[i] = w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			}
			slices.SortFunc(flood, func(a, b *commonv1.Entry) int {
				return strings.Compare(bundle.RecordID(a.GetObject()), bundle.RecordID(b.GetObject()))
			})
			w.lists(flood...)
			w.holds(t, "web1", flood[:records]...)
			if web2 := w.statusLine(t, "web2", "web1", "web2"); len(web2.Info) != 0 || len(web2.Look) > 1 {
				t.Fatalf("web2 has the looks %q and the info %q, want it to pass", web2.Look, web2.Info)
			}
		}, looks: []string{"lists more agent records for it than it may hold"}, info: []string{"not caught up"}},
		{name: "a replay of 1,200 agent records that web1's mark spends, below a new agent record, which takes no room from it", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.keepsAnOlderKeyDoc(t, "web1")
			w.marksAhead("web1", 8*24*time.Hour)
			w.statusOf(t, "web1")
			replay := make([]*commonv1.Entry, 1_200)
			highest := ""
			for i := range replay {
				replay[i] = w.limitedRecord(t, names.ScopeServerPrefix+"web1")
				highest = max(highest, bundle.RecordID(replay[i].GetObject()))
			}
			r := agentRecord(t, "", w.read)
			for bundle.RecordID(r.GetObject()) < highest {
				r = agentRecord(t, "", w.read)
			}
			w.listsInPages(100, false)
			w.lists(append(replay, r)...)
			w.holds(t, "web1", r)
		}},
		{name: "an agent record past web1's room that a later run lists again while the agent pool is full, which still gives the finding", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			_, records, _ := bundle.SafetyNetRoom("agent")
			flood := make([]*commonv1.Entry, records+1)
			for i := range flood {
				flood[i] = w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			}
			w.lists(flood...)
			w.statusOf(t, "web1")
			w.fillsPool(t, bundle.NamespaceRevokeAgent, w.read.PublicKey())
			w.statusOf(t, "web1")
		}, looks: []string{"lists more agent records for it than it may hold"}, info: []string{"not caught up"}},
		{name: "an honest tenant's narrowing turnover over 24 days while every report of web2 reads 140 s old, which the kept set alone takes past web2's room and is no finding", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.co.reportsAs("web2", older(140*time.Second))
			w.listsInPages(5, false)
			for gen := range 4 {
				if gen > 0 {
					w.later(8 * 24 * time.Hour)
				}
				turnover := w.limitedFlood(t, names.ScopeTenant, 15)
				w.lists(turnover...)
				w.holds(t, "web1", turnover...)
				w.statusOf(t, "web1", "web2")
			}
		}, absent: "lists more", info: []string{"lists more narrowing records than this device keeps", "not caught up"}},
		{name: "a record that the host has not caught up with yet", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.lists(agentRecord(t, "", w.read))
		}, info: []string{"not caught up"}},
		{name: "a report that can't be read again after the server's list", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.onList(func() {
				says := "the store is down"
				w.co.reportSays.Store(&says)
			})
		}, info: []string{"can't be checked, because its report could not be read again", "not caught up"}},
		{name: "a report after the server's list that is stale by the clock at that read and not by the clock at the run's start", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			var on atomic.Int64
			start := w.admin.Now
			w.admin.Now = func() time.Time { return start().Add(time.Duration(on.Load())) }
			w.co.now = w.admin.Now
			w.onList(func() {
				on.Store(int64(10 * time.Second))
				w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.TS -= uint64((enrol.MaxReportAge + time.Second) / time.Second) })
			})
		}, info: []string{"can't be checked, because its report could not be read again", "not caught up"}},
		{name: "a report that names other access rules after the server's list, 405 s after the host fell behind", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			w.lists(agentRecord(t, "", w.read))
			w.statusOf(t, "web1")
			w.later(behindShown)
			w.onList(func() { w.co.reportsAs("web1", func(r *hostreport.AppliedReport) { r.Hash = other }) })
		}, looks: []string{"stayed behind"}, info: []string{"can't be checked, because it applied other access rules"}},
		{name: "records of 2 roles that each fit their own role's room and not 1 room together", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			recs := append(bigRecords(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, names.ScopeTenant, 20, w.read),
				bigRecords(t, bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, names.ScopeTenant, 20, w.narrowing)...)
			w.listsInPages(5, false)
			w.lists(recs...)
			w.holds(t, "web1", recs...)
		}},
		{name: "owner records past 1 owner room and inside the 2 owner rooms together", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			recs := bigRecords(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, names.ScopeTenant, 40, w.phone)
			w.listsInPages(5, false)
			w.lists(recs...)
			w.holds(t, "web1", recs...)
		}},
		{name: "a kept record that a later list lacks and that the mark of the report after it spends", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			r := w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.lists()
			w.marksAhead("web1", 8*24*time.Hour)
		}},
		{name: "a kept record that the mark of its 1 host spends, which leaves the kept set", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			r := w.limitedRecord(t, names.ScopeServerPrefix+"web1")
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.marksAhead("web1", 8*24*time.Hour)
			w.statusOf(t, "web1")
			if keptHolds(t, w.paths.Owner, r) {
				t.Fatal("the kept set holds the record that web1's mark spends")
			}
		}},
		{name: "a host that falls behind again 405 s after a run that passed", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.statusOf(t, "web1")
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.later(behindShown)
			w.lists(r, agentRecord(t, "", w.read))
		}, info: []string{"not caught up"}},
		{name: "a record that a later list shows signed only by a key that verified on it before and that the host's access rules do not hold", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			stranger, _ := ed25519Signer(t)
			w.keptAlsoVerified(t, r, stranger.PublicKey())
			w.lists(copyIn(t, r, bundle.NamespaceRevokeAgent, stranger))
		}, looks: []string{"withholds the record"}},
		{name: "a quorum's record that a later list shows only as its bytes that the narrowing key signs in its own namespace", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r := ownerRecordOf(t, nil, w.phone)
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.listsInPages(0, true)
			w.lists(copyIn(t, r, bundle.NamespaceRevokeNarrowing, w.narrowing))
		}, looks: []string{"withholds the record"}},
		{name: "a record that this device posted and the service took and lists for no server", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			if err := held.KeepRecord(w.paths.Owner, agentRecord(t, "", w.read)); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, serversChanged); err != nil || len(w.co.posted) != 1 {
				t.Fatalf("the publish that posts the held record = %v with %d posted, want 1 posted", err, len(w.co.posted))
			}
		}, applied: "version 2", expected: "2", looks: []string{"withholds the record"}},
		{name: "a record that this device posted while its stored head could not be read, which the server's list lacks", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			if err := held.KeepRecord(w.paths.Owner, agentRecord(t, "", w.read)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(w.paths.Owner, localstate.FollowerFile)); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, serversChanged); err != nil || len(w.co.posted) != 1 {
				t.Fatalf("the publish that posts the held record = %v with %d posted, want 1 posted", err, len(w.co.posted))
			}
		}, applied: "version 2", expected: "2", looks: []string{"withholds the record"}},
		{name: "an agent revocation that this device posts while its own posts fill their pool", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.keepsUntilFull(t, func(i int) kept.Record {
				obj := fmt.Appendf(nil, "this device's post %d", i)
				return kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeServerPrefix + "web2", Posted: true, Namespace: bundle.NamespaceRevokeAgent, Object: obj}
			})
			w.holds(t, "web1", w.revokesAgent(t, false)...)
			if said := w.out.String(); !strings.Contains(said, "fill the room that it keeps them in") {
				t.Fatalf("the revocation said %q, want the line of a full pool of this device's posts", said)
			}
		}, info: []string{"the revocations that you posted fill the room that this device keeps them in", "not caught up"}},
		{name: "a post of the tenant past its pool and the pool's stub room, which the service withholds", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			set, err := kept.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			for i, stays := 0, true; stays; i++ {
				obj := fmt.Appendf(nil, "this device's post %d", i)
				set.Put(kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeServerPrefix + "web2", Posted: true, Namespace: bundle.NamespaceRevokeAgent, Object: obj}, worldServers)
				_, stays = set.Get(bundle.RecordID(obj))
			}
			if err := kept.Save(w.paths.Owner, set); err != nil {
				t.Fatal(err)
			}
			if err := held.KeepRecord(w.paths.Owner, agentRecord(t, "", w.read)); err != nil {
				t.Fatal(err)
			}
			if _, err := w.publishFile(t, serversChanged); err != nil || len(w.co.posted) != 1 {
				t.Fatalf("the publish that posts the held record = %v with %d posted, want 1 posted", err, len(w.co.posted))
			}
			w.holds(t, "web1")
		}, applied: "version 2", expected: "2", info: []string{"the revocations that you posted fill the room that this device keeps them in", "not caught up"}},
		{name: "a record that only the tenant's whole list showed and the server's list lacks", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.co.mu.Lock()
			w.co.hides = map[string][]string{"web1": {bundle.RecordID(r.GetObject())}}
			w.co.mu.Unlock()
			w.revokesAgent(t, false)
		}, looks: []string{"withholds the record"}, info: []string{"not caught up"}},
		{name: "an agent revocation whose keep fails, which the next status keeps, and which the server's list lacks", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			keptFile := filepath.Join(w.paths.Owner, localstate.KeptFile)
			if err := os.WriteFile(keptFile, []byte("not a kept set\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			posted := w.revokesAgent(t, false)
			if err := os.Remove(keptFile); err != nil {
				t.Fatal(err)
			}
			w.co.mu.Lock()
			w.co.hides = map[string][]string{"web1": {bundle.RecordID(posted[0].GetObject())}}
			w.co.mu.Unlock()
		}, looks: []string{"withholds the record"}},
		{name: "a record held to keep for status whose file does not read", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			dir := filepath.Join(w.paths.Owner, "held", "keeping")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, strings.Repeat("f", 64)+".json"), []byte("not a record\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, info: []string{"the records that you posted and that this device holds to add to those that it checks by can't be read", "not caught up"}},
		{name: "a kept record that a complete pass of the tenant's whole list lacks, at the server's next report", state: StateNeedsLook, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.hidesFromTenant(r)
			w.holds(t, "web1", append(w.revokesAgent(t, false), r)...)
		}, looks: []string{"withholds the record"}},
		{name: "a kept record that a pass of the tenant's whole list lacks and that ended early", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			r := agentRecord(t, "", w.read)
			w.lists(r)
			w.holds(t, "web1", r)
			w.statusOf(t, "web1")
			w.hidesFromTenant(r)
			w.holds(t, "web1", append(w.revokesAgent(t, true), r)...)
		}},
		{name: "a record that this device posted after a complete pass of the tenant's whole list", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			w.holds(t, "web1", w.revokesAgent(t, false)...)
		}},
		{name: "a list that can't be read", state: StateCurrent, prepare: func(t *testing.T, w *world) { w.co.listFails.Store(true) },
			info: []string{"can't be checked, because the coordination service's list", "not caught up"}},
		{name: "a kept set that can't be read", state: StateCurrent, prepare: func(t *testing.T, w *world) {
			if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.KeptFile), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, info: []string{"can't be checked, because the records that this device has seen can't be read"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			ask := StatusAsk{Hosts: tc.hosts}
			if ask.Hosts == nil {
				ask.Hosts = []string{"web1"}
			}
			st, err := w.publisher().Status(t.Context(), ask)
			if err != nil || len(st.Servers) != 1 {
				t.Fatalf("Status = %+v, %v, want 1 line", st, err)
			}
			line := st.Servers[0]
			for _, c := range []struct{ column, got, want string }{{"applied", line.Applied, tc.applied}, {"expected", line.Expected, tc.expected}, {"pin", line.Pin, tc.pin}} {
				if c.want != "" && c.got != c.want {
					t.Errorf("%s says %s %q, want %q", line.Name, c.column, c.got, c.want)
				}
			}
			if line.State != tc.state || (line.State == StateCurrent && len(line.Look) > 0) {
				t.Errorf("%s has the state %q and the looks %q, want the state %q, and never current beside a look", line.Name, line.State, line.Look, tc.state)
			}
			if unread := slices.Contains([]State{"", StateUnreadable, StateNotEnrolled, StateNoReport, StateUnverifiable}, tc.state); (line.Report == nil) != unread {
				t.Errorf("%s in state %q has the report %+v, want one exactly when a report verified", line.Name, line.State, line.Report)
			}
			said := strings.Join(line.Look, "\n")
			for _, want := range tc.looks {
				if !strings.Contains(said, want) {
					t.Errorf("the looks of %s are %q, want one that says %q", line.Name, said, want)
				}
			}
			if tc.absent != "" && strings.Contains(said, tc.absent) {
				t.Errorf("the looks of %s are %q, want none that says %q", line.Name, said, tc.absent)
			}
			shown := strings.Join(line.Info, "\n")
			if len(line.Info) != len(tc.info) {
				t.Errorf("the info of %s is %q, want %d lines", line.Name, shown, len(tc.info))
			}
			for _, want := range tc.info {
				if !strings.Contains(shown, want) {
					t.Errorf("the info of %s is %q, want one that says %q", line.Name, shown, want)
				}
			}
			if strings.ContainsRune(said, '\x1b') || st.Clean() != (len(tc.looks) == 0) || (len(tc.looks) == 0 && !strings.HasSuffix(line.Reported, " ago") && !strings.HasSuffix(line.Reported, " ahead")) {
				t.Errorf("the status of %s is %+v, want it clean only when no look is wanted, with no raw escape and a report that was made some time ago", line.Name, st)
			}
		})
	}
}

// whileReportIsRead runs change once, between the 2 owner locks of [Publisher.Status], on the service's goroutine before the
// service takes its lock, so change may call the service. It fails the test with Errorf.
func (w *world) whileReportIsRead(t *testing.T, host string, change func() error) {
	t.Helper()
	var ran atomic.Bool
	hook := func(read string) {
		if read != host || !ran.CompareAndSwap(false, true) {
			return
		}
		if err := change(); err != nil {
			t.Errorf("changing the owner state while the report of %s is read: %v", host, err)
		}
	}
	w.co.onReport.Store(&hook)
}

func (w *world) keepsKeyDocBeside(doc *commonv1.Signed) error {
	read, err := hostreport.DecodeKeyDoc(doc.GetPayload())
	if err != nil {
		return err
	}
	s, err := keys.Load(w.paths.Owner)
	if err != nil {
		return err
	}
	if s.Head == nil {
		return errors.New("the state holds no head to keep a key document under")
	}
	s.KeepHostKeyDoc(read.Host, &hosts.KeptKeyDoc{Doc: string(doc.GetPayload()), Sig: string(doc.GetSig()), Floor: read.TS, HeadVersion: s.Head.Version})
	return keys.Save(w.paths.Owner, s)
}

func (f *coordinatorFake) keyDocAfter(host string, d time.Duration) (*commonv1.Signed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	served, err := hostreport.DecodeKeyDoc(f.hostKeys[host].GetPayload())
	if err != nil {
		return nil, err
	}
	return f.keyDocAt(host, time.Unix(int64(served.TS), 0).Add(d)) //nolint:gosec // G115: the decoder holds ts to 2^53-1
}

func (f *coordinatorFake) servedFloor(t *testing.T, host string) uint64 {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, err := hostreport.DecodeKeyDoc(f.hostKeys[host].GetPayload())
	if err != nil {
		t.Fatal(err)
	}
	return doc.TS
}

func TestStatusKeepsEachKeyDocumentThatItVerifies(t *testing.T) {
	t.Parallel()
	dropWeb1 := func(t *testing.T, w *world) { w.saveStore(t, hosts.Hosts{}) }
	web1Only := map[string]hosts.Pin{"web1": hosts.PinKnownHosts}
	tests := []struct {
		name     string
		prepare  func(t *testing.T, w *world)
		host     string
		records  map[string]hosts.Pin
		keeps    map[string]int64
		says     string
		reported string
	}{
		{name: "a host with no record and no certificate keeps its document beside hosts.json, which gets no record of it", host: "web2",
			records: web1Only, keeps: map[string]int64{"web2": 0}},
		{name: "a record whose key document is older than the served one has its floor raised", host: "web1",
			prepare: func(t *testing.T, w *world) { w.keepsAnOlderKeyDoc(t, "web1") }, records: web1Only},
		{name: "a record with no report key whose floor is below the served document takes the document and its report key", host: "web1",
			prepare: func(t *testing.T, w *world) {
				w.co.keyHost(t, "web1")
				store := w.hostStore(t)
				record := store["web1"]
				record.ReportKey, record.KeyDoc = "", &hosts.KeptKeyDoc{Floor: w.co.servedFloor(t, "web1") - 1}
				store["web1"] = record
				w.saveStore(t, store)
			}, records: web1Only, reported: "web1"},
		{name: "a record of this device's upload that a newer served document replaces is no longer marked as an upload", host: "web1",
			prepare: func(t *testing.T, w *world) {
				w.keepsAnOlderKeyDoc(t, "web1")
				store := w.hostStore(t)
				store["web1"].KeyDoc.Uploaded = true
				w.saveStore(t, store)
			}, records: web1Only},
		{name: "a host with no record whose grants document carries a certificate keeps its document and is not pinned", host: "web1",
			prepare: dropWeb1, keeps: map[string]int64{"web1": 0}},
		{name: "a state that records a recovery's lost keys has nothing kept", host: "web2", prepare: func(t *testing.T, w *world) {
			s := w.state(t)
			if err := s.RecordLost(policydoc.AdminKey{Key: keyLineOf(t), Label: "mac"}); err != nil {
				t.Fatal(err)
			}
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}, records: web1Only},
		{name: "a state that marks a key of the head for key revoke's publish has nothing kept", host: "web2", prepare: func(t *testing.T, w *world) {
			line := adminKeys(w.headDoc(t))[0].Key
			w.setState(t, func(s *keys.State) {
				if err := s.MarkRemoving(line); err != nil {
					t.Fatal(err)
				}
			})
		}, records: web1Only},
		{name: "a state that holds a removal's record and no mark has nothing kept", host: "web2", prepare: func(t *testing.T, w *world) {
			w.setState(t, func(s *keys.State) {
				s.Removal = &keys.RemovalRecord{Label: "mac", Lost: "SHA256:" + strings.Repeat("A", 43)}
			})
		}, records: web1Only},
		{name: "a record that another command drops between the reads and the save stays dropped", host: "web1", prepare: func(t *testing.T, w *world) {
			w.keepsAnOlderKeyDoc(t, "web1")
			w.whileReportIsRead(t, "web1", func() error { return hosts.Save(w.paths.Owner, hosts.Hosts{}) })
		}},
		{name: "a key document that a key outside the head signed is not kept", host: "web2", prepare: func(t *testing.T, w *world) {
			stranger, _ := ed25519Signer(t)
			w.co.mu.Lock()
			defer w.co.mu.Unlock()
			doc, err := w.co.keyDocAt("web2", w.co.now())
			if err != nil {
				t.Fatal(err)
			}
			sig, err := sshsig.Sign(stranger, hostreport.NamespaceHostKey, doc.GetPayload())
			if err != nil {
				t.Fatal(err)
			}
			w.co.hostKeys = map[string]*commonv1.Signed{"web2": {Payload: doc.GetPayload(), Sig: sig}}
		}, records: web1Only},
		{name: "a floor that another command kept between the reads and the save does not fall", host: "web2", prepare: func(t *testing.T, w *world) {
			w.whileReportIsRead(t, "web2", func() error {
				newer, err := w.co.keyDocAfter("web2", time.Second)
				if err != nil {
					return err
				}
				return w.keepsKeyDocBeside(newer)
			})
		}, records: web1Only, keeps: map[string]int64{"web2": 1}},
		{name: "a recovery that started between the reads and the save keeps nothing, once a refused revoke cleared its lost keys", host: "web2", prepare: func(t *testing.T, w *world) {
			w.whileReportIsRead(t, "web2", func() error {
				lock, err := localstate.LockMode(w.paths)
				if err != nil {
					return err
				}
				defer func() { _ = lock.Release() }()
				return machine.SetState(w.paths.Mode, machine.Owner, machine.Started)
			})
		}, records: web1Only},
		{name: "a head that a publish moved between the reads and the save keeps nothing", host: "web2", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, serversChanged)
			w.whileReportIsRead(t, "web2", func() error {
				p := w.publisher()
				p.Admin.In = strings.NewReader("y\n")
				return p.Publish(t.Context())
			})
		}, records: web1Only},
		{name: "another command's lock at the save keeps nothing and says so, and the status stands", host: "web2", prepare: func(t *testing.T, w *world) {
			w.whileReportIsRead(t, "web2", func() error {
				lock, err := localstate.LockMode(w.paths)
				if err == nil {
					t.Cleanup(func() { _ = lock.Release() })
				}
				return err
			})
		}, records: web1Only, says: "did not keep the host key documents that verified, because another tilism command holds the owner lock"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			if _, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: []string{tc.host}}); err != nil {
				t.Fatalf("Status = %v", err)
			}
			store := w.hostStore(t)
			if len(store) != len(tc.records) {
				t.Errorf("hosts.json holds %d records, want %d (%v)", len(store), len(tc.records), tc.records)
			}
			for name, pin := range tc.records {
				if store[name].Pin != pin {
					t.Errorf("hosts.json holds %s with the pin %q, want %q", name, store[name].Pin, pin)
				}
			}
			for name, record := range store {
				if record.KeyDoc != nil && (record.KeyDoc.Floor != w.co.servedFloor(t, name) || record.KeyDoc.Uploaded) {
					t.Errorf("the record of %s keeps a key document at the floor %d, uploaded %t, want the served one's, %d, as read", name, record.KeyDoc.Floor, record.KeyDoc.Uploaded, w.co.servedFloor(t, name))
				}
			}
			if tc.reported != "" {
				w.co.mu.Lock()
				served, err := hostreport.DecodeKeyDoc(w.co.hostKeys[tc.reported].GetPayload())
				w.co.mu.Unlock()
				if err != nil || store[tc.reported].ReportKey != served.Key {
					t.Errorf("the record of %s holds the report key %q, want the served document's, %q (%v)", tc.reported, store[tc.reported].ReportKey, served.Key, err)
				}
			}
			kept := w.state(t).HostKeyDocs
			if len(kept) != len(tc.keeps) {
				t.Errorf("the state keeps the key documents of %d hosts, want %d (%v)", len(kept), len(tc.keeps), tc.keeps)
			}
			for name, above := range tc.keeps {
				floor := w.co.servedFloor(t, name) + uint64(above) //nolint:gosec // G115: no row keeps a floor below the served one
				if doc := kept[name]; doc == nil || doc.Floor != floor || doc.HeadVersion != w.state(t).Head.Version {
					t.Errorf("the state keeps %+v for %s, want a document at the floor %d, kept under the head's version", doc, name, floor)
				}
			}
			if said := w.out.String(); !strings.Contains(said, tc.says) {
				t.Errorf("stderr lacks %q:\n%s", tc.says, said)
			}
		})
	}
}

func TestStatusHoldsTheFactsThatTheJSONIsMadeOf(t *testing.T) {
	t.Parallel()
	w := statusWorld(t)
	if _, err := w.publishFile(t, "hosts: {web1: {tags: [web, db]}, web2: {}}\nroutine_sync_hours: 24\n"); err != nil {
		t.Fatal(err)
	}
	w.co.hostRuns(t, "web1", 1, nil)
	st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: []string{"web1", "web2", "web9"}})
	if err != nil || len(st.Servers) != 3 || st.Head == nil {
		t.Fatalf("Status = %+v, %v, want a head and 3 lines", st, err)
	}
	head, err := policydoc.ParseDraft(w.co.head.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	doc := head.DraftDoc()
	var labels []string
	for _, k := range doc.AdminKeys.All() {
		labels = append(labels, k.Label)
	}
	var got []string
	fingerprints := map[string]string{}
	for _, a := range st.Head.Admins {
		got = append(got, a.Label)
		fingerprints[a.Label] = a.Fingerprint
	}
	if st.Head.Version != doc.Version || st.Head.Hash != policydoc.Hash(w.co.head.GetObject()) || !slices.Equal(got, labels) ||
		fingerprints["phone"] != ssh.FingerprintSHA256(w.phone.PublicKey()) || fingerprints["mac"] != ssh.FingerprintSHA256(signertest.PublicKey()) {
		t.Errorf("the head is %+v, want version %d, the hash of the head, and the admin keys %q with their fingerprints", st.Head, doc.Version, labels)
	}
	web1, web2, web9 := st.Servers[0], st.Servers[1], st.Servers[2]
	record := w.hostStore(t)["web1"]
	version := uint64(2)
	if !web1.Listed || !slices.Equal(web1.Tags, []string{"web", "db"}) || web1.HostKey != fingerprintOf(record.Key) || web1.HostKey == "" || web1.PinKind != hosts.PinKnownHosts ||
		web1.ExpectedVersion == nil || *web1.ExpectedVersion != version || web1.Report == nil || web1.Report.Applied == nil || *web1.Report.Applied != version || web1.Report.At.IsZero() {
		t.Errorf("web1 is %+v, want the head's tags, the pinned key and pin, and version 2 expected and applied", web1)
	}
	if !web2.Listed || web2.Tags == nil || len(web2.Tags) != 0 || web2.HostKey != "" || web2.PinKind != "" {
		t.Errorf("web2 is %+v, want listed, no tag, and no key or pin for a host that this device holds no record of", web2)
	}
	if web9.Listed || web9.State != "" || web9.Report != nil || len(web9.Look) != 1 {
		t.Errorf("web9 is %+v, want a line that is not listed, with no state and no report", web9)
	}
}

func TestStatusRefusesWhatItCannotTrustBeforeItShowsALine(t *testing.T) {
	t.Parallel()
	t.Run("a HOST that is an option of another program", func(t *testing.T) {
		t.Parallel()
		w := statusWorld(t)
		calls := len(w.co.timeouts)
		st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: []string{"web1", "-oProxyCommand=x"}})
		var usage *UsageError
		if !errors.As(err, &usage) || len(st.Servers) != 0 || len(w.co.timeouts) != calls {
			t.Errorf("Status = %+v, %v after %d calls to the service, want a usage error, no line and no call", st, err, len(w.co.timeouts)-calls)
		}
	})
	t.Run("a service that serves an older document than this device recorded", func(t *testing.T) {
		t.Parallel()
		w := statusWorld(t)
		if _, err := w.publishFile(t, serversChanged); err != nil {
			t.Fatal(err)
		}
		w.co.chains["web1"] = w.co.chains["web1"][:1]
		st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: []string{"web1"}})
		if err == nil || !strings.Contains(err.Error(), "older access rules") || len(st.Servers) != 0 {
			t.Errorf("Status = %+v, %v, want the floor's refusal and no line", st, err)
		}
	})
}

func TestStatusExpectsTheTopOfADelegatedRun(t *testing.T) {
	t.Parallel()
	w, d := delegatedWorld(t)
	w.serveSteps(t, d, 1)
	st, err := w.publisher().Status(t.Context(), StatusAsk{Hosts: []string{"web1"}})
	if err != nil || len(st.Servers) != 1 || st.Servers[0].Expected != "2" || st.Servers[0].Applied != "version 2" || !st.Clean() {
		t.Errorf("Status = %+v, %v, want web1 clean at version 2, the top of the run, though the owner document under it is version 1", st, err)
	}
}

func TestStatusSaysWhatTheAccountHasToSay(t *testing.T) {
	t.Parallel()
	t.Run("an account that published nothing", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "", nil)
		w.later(0)
		var asked []uint64
		record := func(version uint64) { asked = append(asked, version) }
		w.co.onGetPolicy.Store(&record)
		st, err := w.publisher().Status(t.Context(), StatusAsk{})
		if err != nil || len(st.Info) != 1 || !strings.Contains(st.Info[0], "No policy is published yet") || !st.Clean() || len(st.Servers) != 0 {
			t.Errorf("Status = %+v, %v, want 1 line of information, no server and no look", st, err)
		}
		if !slices.Equal(asked, []uint64{1}) {
			t.Errorf("the service was asked for versions %v, want 1 ask, for version 1, because only its answer says that no policy is published", asked)
		}
		if !st.At.Equal(w.admin.Now()) {
			t.Errorf("Status judged at %v, want the clock of this device, %v, which `status --json` prints as checked_at", st.At, w.admin.Now())
		}
	})
	for _, tc := range []struct {
		name    string
		stop    bool
		servers int
	}{
		{"a head that lapsed, with the servers read", false, 2},
		{"a head that lapsed, when the caller stops at the lapse and no report is read", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			w.later(DefaultLife + time.Hour)
			before := w.co.reportReads.Load()
			st, err := w.publisher().Status(t.Context(), StatusAsk{StopAtLapse: tc.stop})
			if err != nil || !strings.Contains(st.Expired, "The policy expired at") || !strings.Contains(st.Expired, "tilism publish --republish") || len(st.Notes) != 0 || st.Clean() || len(st.Servers) != tc.servers {
				t.Errorf("Status = %+v, %v, want the lapse and the way to renew it in Expired alone, a look and %d servers", st, err, tc.servers)
			}
			if reads := w.co.reportReads.Load() - before; (reads > 0) == tc.stop {
				t.Errorf("Status read %d reports with stop at the lapse %v, want none exactly when it stops", reads, tc.stop)
			}
		})
	}
	signIn, unreadable := "github @octocat, method 0123456789abcdef0123456789abcdef", "x"
	s1, s2 := strings.Repeat("1", 32), strings.Repeat("2", 32)
	for _, tc := range []struct {
		name     string
		page     *ownerv1.ListActivityResponse
		want     []SignIn
		unlisted bool
	}{
		{"sign-ins, one of which can't be read", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{
			{At: 1800000000, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_STARTED, Actor: "console", Subject: s1, Detail: &signIn},
			{At: 1799990000, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_STARTED, Actor: "console", Subject: s2, Detail: &unreadable},
		}}, []SignIn{
			{At: time.Unix(1800000000, 0).UTC(), SessionID: s1, Readable: true, SignIn: ownerchange.SignIn{Method: "github", Identity: "@octocat", MethodID: "0123456789abcdef0123456789abcdef"}},
			{At: time.Unix(1799990000, 0).UTC(), SessionID: s2},
		}, false},
		{"a service that fails the read of the sign-ins", nil, nil, true},
		{"a row whose session ID is outside its grammar refuses the page", &ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{
			{At: 1800000000, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_STARTED, Actor: "console", Subject: "s1", Detail: &signIn},
		}}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			w.co.activity.Store(tc.page)
			st, err := w.publisher().Status(t.Context(), StatusAsk{})
			if err != nil || !slices.Equal(st.SignIns, tc.want) || strings.Contains(st.SignInsUnlisted, "didn't list the sign-ins") != tc.unlisted || len(st.Notes) != 0 || len(st.Servers) != 2 {
				t.Errorf("Status = %+v, %v, want the sign-ins %+v, unlisted %v, both servers and no note", st, err, tc.want, tc.unlisted)
			}
			if st.SignIn == nil || st.SignIn.Listed {
				t.Errorf("Status.SignIn = %+v, want a list that was not read", st.SignIn)
			}
		})
	}
	const ended, ending = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	const key = "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"
	endedBy, noSession := "by "+key+", session "+ending, "by "+key
	for _, tc := range []struct {
		name   string
		detail *string
		want   []SignOut
		listed bool
	}{
		{"a session that another ended", &endedBy, []SignOut{{At: time.Unix(1800000000, 0).UTC(), SessionID: ended, SessionEnd: ownerchange.SessionEnd{ByKey: key, BySession: ending}}}, true},
		{"a session end whose detail names no ending session refuses the page", &noSession, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			w.co.activity.Store(&ownerv1.ListActivityResponse{Events: []*ownerv1.ActivityEvent{
				{At: 1800000000, Kind: ownerv1.ActivityKind_ACTIVITY_KIND_SESSION_ENDED, Actor: "console", Subject: ended, Detail: tc.detail},
			}})
			st, err := w.publisher().Status(t.Context(), StatusAsk{})
			if err != nil || !slices.Equal(st.SignOuts, tc.want) || st.SignOutsListed != tc.listed || len(st.Notes) != 0 || len(st.Servers) != 2 {
				t.Errorf("Status = %+v, %v, want the sign-outs %+v, listed %v, both servers and no note", st, err, tc.want, tc.listed)
			}
		})
	}
	t.Run("a signed policy that waits to be sent", func(t *testing.T) {
		t.Parallel()
		w := statusWorld(t)
		file := filepath.Join(w.paths.Owner, localstate.PendingPublishFile)
		if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := w.publisher().Status(t.Context(), StatusAsk{})
		if err != nil || len(st.Notes) != 1 || !strings.Contains(st.Notes[0], file) || st.Clean() || len(st.Servers) != 2 {
			t.Errorf("Status = %+v, %v, want the file that waits, a look and both servers", st, err)
		}
	})
}

func TestTheConsoleIsTheHeadsOnceTheDeviceHoldsOne(t *testing.T) {
	s := keys.State{ConsoleURL: "https://signup.example.com"}
	head := policydoc.Doc{Services: policydoc.Services{ConsoleURL: "https://console.example.com"}}
	for _, tt := range []struct {
		name string
		head *policydoc.Doc
		want string
	}{
		{"a head that names a console", &head, "https://console.example.com"},
		{"a head that names none", &policydoc.Doc{}, ""},
		{"no head", nil, "https://signup.example.com"},
	} {
		if got := consoleOf(s, tt.head); got != tt.want {
			t.Errorf("%s: consoleOf = %q, want %q", tt.name, got, tt.want)
		}
	}
}
