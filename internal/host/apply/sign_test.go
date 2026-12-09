package apply

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/signedjournal"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	delegationID    = "host-s1"
	deploy          = "deploy"
	delegateExpires = nowUnix + 3*86400
	headExpires     = nowUnix + 7*86400
)

type delegated struct {
	*rig
	b         *inbox
	chip      *tpmtest.Chip
	agent     ssh.Signer
	agentName string
	head      policydoc.Doc
	signs     int
	command   func(keys int) int
}

type headFor func(t *testing.T, admins []string, key, agent string) (head policydoc.Doc, agentName string)

func newDelegated(t *testing.T, edit func(*policydoc.Doc)) *delegated {
	t.Helper()
	return newDelegatedWith(t, []ssh.Signer{signer(t, "admin")}, atCap, smallHead(edit))
}

func smallHead(edit func(*policydoc.Doc)) headFor {
	return func(t *testing.T, admins []string, key, agent string) (policydoc.Doc, string) {
		t.Helper()
		head := policydoc.Doc{
			Tenant: tenant, Expires: headExpires, AdminThreshold: 1,
			AdminKeys:   policydoc.NewList(policydoc.AdminKey{Key: admins[0], Label: "laptop", Kind: "software"}),
			Hosts:       entriesOf(t, policydoc.Entry[policydoc.Host]{Name: server}),
			Agents:      entriesOf(t, policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: agent}}),
			Delegations: entriesOf(t, policydoc.Entry[policydoc.Delegation]{Name: delegationID, Value: hostDelegation(key)}),
		}
		if edit != nil {
			edit(&head)
		}
		return head, "agent-m"
	}
}

func hostDelegation(key string) policydoc.Delegation {
	return policydoc.Delegation{
		Keys: policydoc.NewList(key), Quorum: 1, Expires: delegateExpires, Host: server,
		Scope: policydoc.Scope{Hosts: policydoc.NewList(server), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList(deploy), MaxTTL: 3600},
	}
}

func newDelegatedWith(t *testing.T, admins []ssh.Signer, command func(keys int) int, makeHead headFor) *delegated {
	t.Helper()
	r := newRig(t)
	d := &delegated{rig: r, b: newInbox(t), chip: tpmtest.New(), agent: signer(t, "agent"), command: command}
	d.chip.OnSign = func() { d.signs++ }
	r.tpm, r.admins, r.admin = d.chip, admins, admins[0]
	r.enrol()
	set, key, _, err := delegatekey.Ensure(t.Context(), d.chip, delegatekey.Set{}, r.clock)
	must(t, err)
	must(t, r.store().SetDelegateKeys(t.Context(), set))
	lines := make([]string, len(admins))
	for i, a := range admins {
		lines[i] = line(a.PublicKey())
	}
	d.head, d.agentName = makeHead(t, lines, line(key), line(d.agent.PublicKey()))
	d.head.Version, d.head.Previous = firstPolicy, policydoc.Hash([]byte("a policy before the anchor's"))
	raw, err := policydoc.Encode(&d.head)
	must(t, err)
	signed := policydoc.Signed{Doc: raw}
	for _, a := range admins {
		sig, err := sshsig.Sign(a, policydoc.Namespace, raw)
		must(t, err)
		signed.Sigs = append(signed.Sigs, sig)
	}
	r.anchored(policydoc.Anchor{Keys: lines, Threshold: int(d.head.AdminThreshold), Version: firstPolicy, Hash: policydoc.Hash(raw)}) //nolint:gosec // a threshold of at most 15
	must(t, r.store().SetAccounts(t.Context(), accounts.Record{Created: []string{deploy}}))
	r.accts.have[deploy] = true
	first := r.doc(1, "", d.tied)
	r.enrolFor(first)
	_, _, err = r.apply(Options{}, first)
	must(t, err)
	d.b.putPolicy(firstPolicy, signed)
	d.b.putMarker(firstPolicy)
	_, rep, err := r.walk(d.b)
	must(t, err)
	if r.appliedHash() == "" || r.followed().Version != firstPolicy || len(rep.Dangers) != 0 {
		t.Fatalf("the setup applied %q and follows version %d, with dangers %q; want a document applied and version %d", r.appliedHash(), r.followed().Version, rep.Dangers, firstPolicy)
	}
	d.allow(deploy)
	return d
}

func (d *delegated) tied(g *bundle.Grants) {
	h := d.head
	g.AdminKeys = bundle.NewList(mapList(h.AdminKeys, func(k policydoc.AdminKey) string { return k.Key })...)
	g.ReadKeys = bundle.NewList(mapList(h.ReadKeys, func(k policydoc.ReadKey) string { return k.Key })...)
	g.AdminThreshold, g.Expires, g.RoutineCA, g.RoutineCAOperator, g.NarrowingKey = h.AdminThreshold, h.Expires, h.RoutineCA, h.RoutineCAOperator, h.NarrowingKey
	g.SyncKeys, g.RoutineSyncHours, g.BreakGlass = h.SyncKeys, h.RoutineSyncHours, h.BreakGlass
	agent, _ := h.Agents.Get(d.agentName)
	g.Agents = entriesOf(d.t, bundle.Entry[bundle.Agent]{Name: d.agentName, Value: bundle.Agent{Keys: bundle.NewList(agent.Key)}})
	principal := deploy + "@" + server
	var lines []bundle.Line
	var dels []canon.Entry[bundle.Delegation]
	for e := range h.Delegations.All() {
		s := e.Value.Scope
		if !h.CoversHost(s.Hosts, server) || !canon.ListHas(s.Accounts, deploy) {
			continue
		}
		dels = append(dels, bundle.Entry[bundle.Delegation]{Name: e.Name, Value: bundle.Delegation{
			Keys: e.Value.Keys, Quorum: e.Value.Quorum, Expires: e.Value.Expires,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: s.Kinds, Accounts: s.Accounts},
		}})
		if e.Name != delegationID && lines == nil && s.Commands.Len() == 0 {
			lines = fillLines(e.Name, principal, d.command(e.Value.Keys.Len()))
		}
	}
	lines = append(lines, bundle.Line{CA: delegationID, Principal: principal})
	g.Delegations = entriesOf(d.t, dels...)
	g.Accounts = entriesOf(d.t, bundle.Entry[bundle.Account]{Name: deploy, Value: bundle.Account{Bounded: bundle.NewList(lines...)}})
}

const (
	maxBounded     = 128
	keyLineBesides = 400
	fillSlack      = 64 << 10
)

func fillLines(ca, principal string, command int) []bundle.Line {
	from := strings.TrimSuffix(strings.Repeat("2001:db8::/32,", 14), ",")
	lines := make([]bundle.Line, maxBounded-1)
	for i := range lines {
		head := fmt.Sprintf("/usr/local/bin/task-%03d ", i)
		lines[i] = bundle.Line{CA: ca, Principal: principal, Command: head + strings.Repeat("x", command-len(head)), From: from}
	}
	return lines
}

func atCap(keys int) int {
	return (render.MaxKeysFile-fillSlack)/((maxBounded-1)*keys) - keyLineBesides
}

func overCap(int) int { return 8100 }

func (d *delegated) allow(account string) {
	d.t.Helper()
	raw, err := delegatecheck.Encode(delegatecheck.Config{Rules: []delegatecheck.RuleConfig{{Agent: d.agentName, Host: server, Account: account, MaxTTL: "1h"}}})
	must(d.t, err)
	d.writeConfig(raw)
}

func (d *delegated) writeConfig(raw []byte) {
	d.t.Helper()
	must(d.t, os.WriteFile(filepath.Join(d.etcDir, "delegate.json"), raw, 0o600))
}

func (d *delegated) request(id string) agentdoc.Request {
	d.t.Helper()
	req := agentdoc.Request{Account: deploy, Agent: d.agentName, Host: server, ID: id, Reason: "rotate the logs", Tenant: tenant,
		TS: uint64(d.clock.Unix()), TTL: 1800} //nolint:gosec // a fixed positive time
	payload, err := canon.Encode(req)
	must(d.t, err)
	sig, err := sshsig.Sign(d.agent, agentdoc.NamespaceRequest, payload)
	must(d.t, err)
	d.b.put(wire.KindRequest, verify.Signed{Raw: payload, Sigs: [][]byte{sig}})
	return req
}

const requestID = "0123456789abcdef0123456789abcdef"

func nthID(n int) string { return fmt.Sprintf("1%031x", n) }

func (b *inbox) approvals() (spool.Approvals, bool) {
	b.t.Helper()
	raw, err := os.ReadFile(filepath.Join(b.base, "outbox", spool.ApprovalsName))
	if errors.Is(err, os.ErrNotExist) {
		return spool.Approvals{}, false
	}
	must(b.t, err)
	a, err := spool.DecodeApprovals(raw)
	must(b.t, err)
	return a, true
}

func (d *delegated) journal() signedjournal.Journal {
	d.t.Helper()
	j, err := d.store().Signed(d.t.Context())
	must(d.t, err)
	return j
}

func signerDangers(rep Report) []string {
	var out []string
	for _, l := range rep.Dangers {
		for _, prefix := range []string{"the host signs", "the journal of signed requests", "approvals.json", "the host's delegate key"} {
			if strings.HasPrefix(l, prefix) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}

func verdicts(rep Report) []string {
	out := make([]string, len(rep.Signings))
	for i, l := range rep.Signings {
		l, _, _ = strings.Cut(l, ", serial")
		if head, rest, ok := strings.Cut(l, " refused "); ok {
			if strings.HasPrefix(head, "request sha256:") {
				head = "request sha256:<hash>:"
			}
			code, _, _ := strings.Cut(rest, ":")
			l = head + " refused " + code
		}
		out[i] = l
	}
	return out
}

func TestTheSignerSignsAPassingRequestOnceAcrossRuns(t *testing.T) {
	d := newDelegated(t, nil)
	req := d.request(requestID)
	_, rep, err := d.walk(d.b)
	must(t, err)
	a, ok := d.b.approvals()
	if !ok || len(a.Entries) != 1 || a.Entries[0].ID != requestID || !d.journal().Has(requestID) || len(rep.Dangers) != 0 ||
		!slices.Equal(verdicts(rep), []string{"request " + requestID + ": signed"}) {
		t.Fatalf("approvals.json is %+v, %v, the journal holds the request: %v, the run said %q with dangers %q; want 1 certificate, journaled, and 1 signed line",
			a, ok, d.journal().Has(requestID), rep.Signings, rep.Dangers)
	}
	pub, err := ssh.ParsePublicKey(a.Entries[0].Cert)
	must(t, err)
	cert, _ := pub.(*ssh.Certificate)
	if err := approval.CheckDelegateCert(d.head, tenant, delegationID, req, cert, d.clock); err != nil {
		t.Errorf("the delegation does not accept the certificate in approvals.json: %v", err)
	}
	d.request(requestID)
	_, rep, err = d.walk(d.b)
	must(t, err)
	if want := []string{"request " + requestID + ": refused stale"}; !slices.Equal(verdicts(rep), want) || d.signs != 1 {
		t.Errorf("the second run signed the request again: it said %q and the chip signed %d times; want %q and 1", rep.Signings, d.signs, want)
	}
}

func TestARolledBackHostDrainsRequestsAndSignsNothing(t *testing.T) {
	d := newDelegated(t, nil)
	_, err := d.pipeline().Run(t.Context(), Trigger{RollBack: true}, nil)
	must(t, err)
	d.request(requestID)
	_, _, err = d.walk(d.b)
	must(t, err)
	if a, ok := d.b.approvals(); ok || len(d.b.left()) != 0 || d.file("delegate-signed.json") != nil {
		t.Errorf("approvals.json holds %d entries on a rolled-back host (there: %v), the inbox holds %v and the journal is there: %v; want neither file and an empty inbox",
			len(a.Entries), ok, d.b.left(), d.file("delegate-signed.json") != nil)
	}
}

func TestTheSignerSignsNothingWithoutItsLocalConfig(t *testing.T) {
	for _, c := range []struct {
		name    string
		config  []byte
		dangers int
	}{
		{"no delegate.json", nil, 0},
		{"a delegate.json with no rule", []byte(`{"rules":[]}`), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegated(t, nil)
			if c.config == nil {
				must(t, os.Remove(filepath.Join(d.etcDir, "delegate.json")))
			} else {
				d.writeConfig(c.config)
			}
			d.request(requestID)
			_, rep, err := d.walk(d.b)
			must(t, err)
			if want := []string{"requests: 1 refused no_config"}; !slices.Equal(verdicts(rep), want) || len(signerDangers(rep)) != c.dangers || d.signs != 0 {
				t.Errorf("%s: %q with dangers %q, and the chip signed %d times; want %q, %d danger lines and no signature",
					c.name, rep.Signings, signerDangers(rep), d.signs, want, c.dangers)
			}
		})
	}
}

type swappedChip struct {
	*tpmtest.Chip
	other tpmkey.Handle
}

func (c swappedChip) Load(b tpmkey.Blob) (tpmkey.Handle, error) {
	h, err := c.Chip.Load(b)
	return swappedHandle{Handle: h, other: c.other}, err
}

type swappedHandle struct {
	tpmkey.Handle
	other tpmkey.Handle
}

func (h swappedHandle) Public() *ecdsa.PublicKey { return h.Handle.Public() }

func (h swappedHandle) Sign(digest [sha256.Size]byte) (r, s *big.Int, err error) {
	return h.other.Sign(digest)
}

type unclosableChip struct{ *tpmtest.Chip }

func (c unclosableChip) Load(b tpmkey.Blob) (tpmkey.Handle, error) {
	h, err := c.Chip.Load(b)
	return unclosableHandle{h}, err
}

type unclosableHandle struct{ tpmkey.Handle }

func (unclosableHandle) Close() error { return errors.New("the TPM did not flush the key") }

func TestTheSignerKeepsNothingThatItsOwnStepsRefuse(t *testing.T) {
	full := signedjournal.Journal{}
	for i := range signedjournal.MaxEntries {
		var err error
		full, err = full.Add(signedjournal.Entry{Cert: []byte("a certificate"), ID: nthID(i), TS: nowUnix})
		must(t, err)
	}
	var doc verify.Signed
	var record string
	besides := func(t *testing.T, d *delegated) {
		doc = d.doc(2, d.appliedHash(), d.tied)
		rec := d.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "someone").PublicKey())})}, d.admin)
		d.b.put(wire.KindGrants, doc)
		d.b.put(wire.KindRevocation, rec)
		record = hash(rec)
	}
	landed := func(d *delegated, _ Report) string {
		if d.appliedHash() != hash(doc) || d.kept(record) == nil {
			return fmt.Sprintf("the document applied is %q and the record is kept: %v; want %q and kept", d.appliedHash(), d.kept(record) != nil, hash(doc))
		}
		return ""
	}
	for _, c := range []struct {
		name     string
		set      func(t *testing.T, d *delegated)
		verdict  []string
		fault    string
		signs    int
		failsRun bool
		also     func(d *delegated, rep Report) string
	}{
		{"rule for another account", func(_ *testing.T, d *delegated) { d.allow("other") },
			[]string{"request " + requestID + ": refused rule"}, "", 0, false, nil},
		{"an account that reaches root since the render", func(_ *testing.T, d *delegated) {
			d.scan = rootreach.Result{Seeds: []names.Seed{{Account: deploy, Reason: "it joined sudo"}}}
		}, []string{"request " + requestID + ": refused scope"}, "", 0, false, nil},
		{"a TPM that signs under another key", func(t *testing.T, d *delegated) {
			other := tpmtest.New()
			other.OnSign = func() { d.signs++ }
			b, err := other.Create()
			must(t, err)
			h, err := other.Load(b)
			must(t, err)
			d.tpm = swappedChip{Chip: d.chip, other: h}
		}, nil, "a certificate that its delegation does not accept", 1, false, nil},
		{"a TPM that fails", func(t *testing.T, d *delegated) {
			d.chip.LoadErr = errors.New("the TPM does not answer")
			besides(t, d)
		}, nil, "the TPM does not answer", 0, false, landed},
		{"a revoked agent", func(_ *testing.T, d *delegated) {
			d.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(d.agent.PublicKey())})}, d.admin)
		}, []string{"request " + requestID + ": refused revoked"}, "", 1, false, nil},
		{"journal_full", func(t *testing.T, d *delegated) { must(t, d.store().SetSigned(t.Context(), full)) },
			[]string{"requests: 1 refused journal_full"}, "", 0, false, nil},
		{"a damaged journal", func(t *testing.T, d *delegated) {
			must(t, os.WriteFile(filepath.Join(d.stateDir, "delegate-signed.json"), []byte("{"), 0o600))
		}, nil, "delegate-signed.json", 0, false, nil},
		{"a run that is RunBudget old", func(t *testing.T, d *delegated) {
			keys, _, err := d.store().DelegateKeys(t.Context())
			must(t, err)
			spare, _, err := delegatekey.Rotate(t.Context(), d.chip, keys, keys.Pubs(), d.clock)
			must(t, err)
			spare.Pending = keys.Pending
			must(t, d.store().SetDelegateKeys(t.Context(), spare))
			d.begin = func(context.Context) { d.clock = d.clock.Add(RunBudget) }
		}, []string{"requests: 1 wait for a later run, since this run is at least 5m0s old (RunBudget)"}, "", 0, false, func(_ *delegated, rep Report) string {
			if linesWith(rep.Dangers, "the run destroyed 1 delegate keys") != 1 {
				return fmt.Sprintf("the epilogue pruned no key: %q", rep.Dangers)
			}
			return ""
		}},
		{"a run that turns RunBudget old in the scan, with a TPM that fails", func(_ *testing.T, d *delegated) {
			d.onScan = func() { d.clock = d.clock.Add(RunBudget) }
			d.chip.LoadErr = errors.New("the TPM does not answer")
		}, []string{"requests: 1 wait for a later run, since this run is at least 5m0s old (RunBudget)"}, "", 0, false, nil},
		{"a request that does not verify, with a TPM that fails", func(t *testing.T, d *delegated) {
			d.agent = signer(t, "not the agent")
			d.chip.LoadErr = errors.New("the TPM does not answer")
		}, []string{"request sha256:<hash>: refused no_agent"}, "", 0, false, nil},
		{"an inbox step that failed", func(t *testing.T, d *delegated) {
			besides(t, d)
			d.writeFail = func(path string) error {
				if strings.Contains(path, "/records/") {
					return errFailed
				}
				return nil
			}
		}, []string{"requests: 1 refused revoked"}, "", 0, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegated(t, nil)
			c.set(t, d)
			journal := d.file("delegate-signed.json")
			d.request(requestID)
			_, rep, err := d.walk(d.b)
			a, _ := d.b.approvals()
			held := slices.ContainsFunc(a.Entries, func(e spool.Approval) bool { return e.ID == requestID })
			dangers, faults := signerDangers(rep), 0
			if c.fault != "" {
				faults = 1
			}
			switch {
			case (err != nil) != c.failsRun || len(dangers) != faults || (faults == 1 && !strings.Contains(dangers[0], c.fault)) || !slices.Equal(verdicts(rep), c.verdict):
				t.Errorf("%s: the run's error is %v, it said %q with dangers %q; want an error: %t, %q, and %d danger line that says %q",
					c.name, err, rep.Signings, dangers, c.failsRun, c.verdict, faults, c.fault)
			case held || !bytes.Equal(d.file("delegate-signed.json"), journal) || d.signs != c.signs:
				t.Errorf("%s: signed, and kept: approvals.json holds the request: %v, the journal changed: %v, the chips signed %d times; want nothing kept and %d signatures",
					c.name, held, !bytes.Equal(d.file("delegate-signed.json"), journal), d.signs, c.signs)
			case c.also != nil:
				if why := c.also(d, rep); why != "" {
					t.Errorf("%s: %s", c.name, why)
				}
			}
		})
	}
}

func TestCheck10RefusesARequestWhoseKeysFileIsOverTheCap(t *testing.T) {
	t.Parallel()
	var keys []string
	for i := range 16 {
		keys = append(keys, line(signer(t, fmt.Sprintf("filler %02d", i)).PublicKey()))
	}
	filler := policydoc.Delegation{
		Keys: policydoc.NewList(keys...), Quorum: 1, Expires: delegateExpires,
		Scope: policydoc.Scope{Hosts: policydoc.NewList(server), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList(deploy), MaxTTL: 3600},
	}
	d := newDelegatedWith(t, []ssh.Signer{signer(t, "admin")}, overCap, smallHead(func(head *policydoc.Doc) {
		own, _ := head.Delegations.Get(delegationID)
		head.Delegations = entriesOf(t,
			policydoc.Entry[policydoc.Delegation]{Name: "d01", Value: filler},
			policydoc.Entry[policydoc.Delegation]{Name: delegationID, Value: own})
	}))
	keysFile, _, err := d.gens().LiveFile(path.Join(render.KeysDir, deploy), 4*render.MaxKeysFile)
	must(t, err)
	if len(keysFile) <= render.MaxKeysFile {
		t.Fatalf("deploy's keys file is %d bytes; want it over render.MaxKeysFile, %d", len(keysFile), render.MaxKeysFile)
	}
	d.request(requestID)
	_, rep, err := d.walk(d.b)
	must(t, err)
	const noLine = ": refused revoked: the live generation has no line of the delegation for the certificate"
	if n := linesWith(rep.Signings, noLine); n != 1 || len(rep.Signings) != 1 || len(rep.Dangers) != 0 {
		t.Errorf("the run said %q with dangers %q; want the 1 request refused as revoked and no danger", rep.Signings, rep.Dangers)
	}
}

func TestTheSignerJournalsARequestThroughAFaultAfterItsSignature(t *testing.T) {
	for _, c := range []struct {
		name  string
		set   func(t *testing.T, d *delegated)
		fault string
	}{
		{"approvals.json that cannot be written", func(t *testing.T, d *delegated) {
			must(t, os.Mkdir(filepath.Join(d.b.base, "outbox", spool.ApprovalsName), 0o700))
		}, "approvals.json was not written"},
		{"a key that does not close", func(_ *testing.T, d *delegated) { d.tpm = unclosableChip{d.chip} }, "the TPM did not flush the key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegated(t, nil)
			c.set(t, d)
			d.request(requestID)
			_, rep, err := d.walk(d.b)
			if dangers := signerDangers(rep); err != nil || len(dangers) != 1 || !strings.Contains(dangers[0], c.fault) || !d.journal().Has(requestID) || d.signs != 1 {
				t.Errorf("%s: the run's error is %v, its dangers %q, the journal holds the request: %v, and the chip signed %d times; want no error, 1 danger line that says %q, the request journaled and 1 signature",
					c.name, err, dangers, d.journal().Has(requestID), d.signs, c.fault)
			}
		})
	}
}

func TestTheSignerReadsEachRunFactFromTheHost(t *testing.T) {
	withSync := func(d *policydoc.Doc) {
		d.SyncKeys, d.RoutineSyncHours = policydoc.NewList(line(p384Signer("sync").PublicKey())), 24
	}
	for _, c := range []struct {
		name string
		edit func(*policydoc.Doc)
		set  func(t *testing.T, d *delegated)
	}{
		{"no policy-marker.json", nil, func(t *testing.T, d *delegated) { must(t, d.store().DropPolicyMarker(t.Context())) }},
		{"sync marks 25 h old", withSync, func(t *testing.T, d *delegated) {
			must(t, d.store().RecordSync(t.Context(), nowUnix))
			d.clock = time.Unix(nowUnix+25*3600, 0)
			must(t, d.store().SetTimeMark(t.Context(), uint64(d.clock.Unix()-60))) //nolint:gosec // a fixed positive time
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegated(t, c.edit)
			c.set(t, d)
			d.request(requestID)
			_, rep, err := d.walk(d.b)
			must(t, err)
			if want := []string{"requests: 1 refused chain"}; !slices.Equal(verdicts(rep), want) {
				t.Errorf("%s: %q; want %q", c.name, rep.Signings, want)
			}
		})
	}
}

func TestTheSignerReadsAnUnfinishedReadmissionFromTheHost(t *testing.T) {
	d := newDelegated(t, nil)
	must(t, d.store().SetReadmitting(t.Context(), state.Readmission{Doc: d.appliedHash(), Since: nowUnix}))
	if l, err := d.pipeline().liveRender(t.Context()); err != nil || !l.Readmitting {
		t.Errorf("liveRender = %+v, %v; want a readmission that is unfinished", l, err)
	}
}

func TestTheSignerConvergesFromEachCrashPoint(t *testing.T) {
	for _, point := range []string{"signed-journaled", "approvals-written"} {
		t.Run(point, func(t *testing.T) {
			d := newDelegated(t, nil)
			d.request(requestID)
			d.crash = point
			if _, _, err := d.walk(d.b); err == nil {
				t.Fatalf("the run was not killed at %s", point)
			}
			d.crash = ""
			a, _ := d.b.approvals()
			if slices.ContainsFunc(a.Entries, func(e spool.Approval) bool { return !d.journal().Has(e.ID) }) {
				t.Fatalf("%s: approvals.json holds a certificate that the journal lacks", point)
			}
			d.request(requestID)
			_, _, err := d.walk(d.b)
			must(t, err)
			j := d.journal()
			a, ok := d.b.approvals()
			if !ok || len(a.Entries) != 1 || len(j.Entries) != 1 || a.Entries[0].ID != requestID || !bytes.Equal(a.Entries[0].Cert, j.Entries[0].Cert) || d.signs != 1 {
				t.Errorf("%s: after the next run approvals.json holds %d entries (there: %v) and the journal %d, and the chip signed %d times; want the same 1 certificate in both, signed once",
					point, len(a.Entries), ok, len(j.Entries), d.signs)
			}
		})
	}
}

func entriesOf[V any](t testing.TB, pairs ...canon.Entry[V]) canon.Entries[V] {
	t.Helper()
	e, err := canon.NewEntries(pairs...)
	must(t, err)
	return e
}

func mapList[T, U any](l canon.List[T], f func(T) U) []U {
	out := make([]U, 0, l.Len())
	for _, v := range l.All() {
		out = append(out, f(v))
	}
	return out
}
