package main

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	reasonCarry    = "Carry"
	carryRecordTS  = 1_690_000_000
	carryPairTS    = signerNow
	carryPrincipal = "deploy@db1"
)

var carryServers = []string{"db1", "web1"}

const carryNewServer = "db2"

type carryJudgement struct {
	in     bundle.CarryInput
	pairs  []bundle.Revocation
	drops  func(id string, retire bool, i int) bool
	agents bool
}

func (j carryJudgement) packed() []bundle.Revocation {
	if j.agents {
		return j.pairs[:len(j.pairs)-1]
	}
	return j.pairs
}

type carryKit struct {
	*signerKit
	signers map[string]ssh.Signer
}

func newCarryKit(k *signerKit) *carryKit {
	return &carryKit{signerKit: k, signers: map[string]ssh.Signer{}}
}

func (c *carryKit) signer(name string) ssh.Signer {
	if s, ok := c.signers[name]; ok {
		return s
	}
	seed := sha256.Sum256([]byte("tlmaccess testvectors signer carry key " + name))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	c.signers[name] = s
	return s
}

func (c *carryKit) line(name string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.signer(name).PublicKey())))
}

func (c *carryKit) adminKey(label string) policydoc.AdminKey {
	line := c.admins[0]
	if label != "laptop" {
		line = c.line(label)
	}
	return policydoc.AdminKey{Key: line, Label: label, Kind: "software"}
}

func (c *carryKit) policy(version uint64, previous string, admins []string, threshold uint64, narrowing string, servers []string) policydoc.Doc {
	keys := make([]policydoc.AdminKey, len(admins))
	for i, label := range admins {
		keys[i] = c.adminKey(label)
	}
	hosts := make([]policydoc.Entry[policydoc.Host], len(servers))
	for i, s := range servers {
		hosts[i] = policydoc.Entry[policydoc.Host]{Name: s}
	}
	return policydoc.Doc{
		Tenant: signerTenant, Version: version, Previous: previous, Expires: signerExpires,
		AdminKeys: policydoc.NewList(keys...), AdminThreshold: threshold,
		RoutineCA: c.line("routine"), NarrowingKey: c.line(narrowing),
		Hosts: ents(hosts...),
	}
}

func (c *carryKit) grants(d policydoc.Doc, server string, version uint64, previous string) bundle.Grants {
	var admins []string
	for _, k := range d.AdminKeys.All() {
		admins = append(admins, k.Key)
	}
	g := bundle.Grants{
		Tenant: d.Tenant, Server: server, Version: version, Previous: previous, Expires: d.Expires,
		AdminKeys: bundle.NewList(admins...), AdminThreshold: d.AdminThreshold, RoutineCA: d.RoutineCA, NarrowingKey: d.NarrowingKey,
		Accounts: ents(
			bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{RoutinePrincipals: bundle.NewList("deploy@" + server)}},
			bundle.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("ops@" + server)}},
		),
	}
	var agents []bundle.Entry[bundle.Agent]
	for a := range d.Agents.All() {
		agents = append(agents, bundle.Entry[bundle.Agent]{Name: a.Name, Value: bundle.Agent{Keys: bundle.NewList(a.Value.Key)}})
	}
	if len(agents) > 0 {
		g.Agents = ents(agents...)
	}
	return g
}

type sceneAgents struct {
	head, next map[string]string
	reaching   []string
}

func (c *carryKit) agentEntries(agents map[string]string) policydoc.Entries[policydoc.Agent] {
	var out []policydoc.Entry[policydoc.Agent]
	for name, label := range agents {
		out = append(out, policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: c.line(label)}})
	}
	if len(out) == 0 {
		return policydoc.Entries[policydoc.Agent]{}
	}
	return ents(out...)
}

func (c *carryKit) grantsBytes(g bundle.Grants) []byte {
	_, raw, err := bundle.NewGrantsDraft(g)
	c.keep(err)
	return raw
}

type carryScene struct {
	head, next      policydoc.Doc
	headRaw         []byte
	policy, keyList signer.Document
	bases           map[string]bundle.Grants
	baseRaw         map[string][]byte
	bundles         map[string]bundle.Grants
	baseKeys        []string
	nextServers     []string
}

func (c *carryKit) scene(admins, nextAdmins []string, threshold uint64, baseKeys ...string) *carryScene {
	return c.sceneWith(sceneAgents{}, nil, admins, nextAdmins, threshold, baseKeys...)
}

func (c *carryKit) sceneWith(agents sceneAgents, onlyNext []string, admins, nextAdmins []string, threshold uint64, baseKeys ...string) *carryScene {
	nextServers := slices.Concat(carryServers, onlyNext)
	head := c.policy(1, "", admins, threshold, "narrowing-old", carryServers)
	head.Agents = c.agentEntries(agents.head)
	policy1, _ := c.pair(head)
	next := c.policy(2, policydoc.Hash(policy1.Msg), nextAdmins, threshold, "narrowing-new", nextServers)
	next.Agents = c.agentEntries(agents.next)
	policy2, keyList2 := c.pair(next)
	s := &carryScene{
		head: head, next: next, headRaw: policy1.Msg, policy: policy2, keyList: keyList2,
		bases: map[string]bundle.Grants{}, baseRaw: map[string][]byte{}, bundles: map[string]bundle.Grants{},
		baseKeys: baseKeys, nextServers: nextServers,
	}
	for _, srv := range carryServers {
		base := c.grants(head, srv, 1, "")
		if agents.reaching != nil && !slices.Contains(agents.reaching, srv) {
			base.Agents = bundle.Entries[bundle.Agent]{}
		}
		s.bases[srv], s.baseRaw[srv] = base, c.grantsBytes(base)
		s.bundles[srv] = c.grants(next, srv, 2, policydoc.Hash(s.baseRaw[srv]))
		c.keep(signer.CheckBundleTie(next, s.bundles[srv]))
	}
	for _, srv := range onlyNext {
		s.bundles[srv] = c.grants(next, srv, 1, "")
		c.keep(signer.CheckBundleTie(next, s.bundles[srv]))
	}
	return s
}

type carryRecord struct {
	raw     []byte
	ns      string
	sigs    [][]byte
	signers []ssh.PublicKey
}

var recordNamespaces = map[bundle.Kind]string{
	bundle.KindRevokeNarrowing: bundle.NamespaceRevokeNarrowing,
	bundle.KindRevokeAgent:     bundle.NamespaceRevokeAgent,
}

func (c *carryKit) record(kind bundle.Kind, rev bundle.Revocation, signers ...string) carryRecord {
	ns := cmp.Or(recordNamespaces[kind], bundle.NamespaceRevokeOwner)
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	c.keep(err)
	r := carryRecord{raw: raw, ns: ns}
	for _, name := range signers {
		sig, err := sshsig.Sign(c.signer(name), ns, raw)
		c.keep(err)
		r.sigs = append(r.sigs, sig)
		r.signers = append(r.signers, c.signer(name).PublicKey())
	}
	return r
}

func (r carryRecord) id() string { return bundle.RecordID(r.raw) }

func (r carryRecord) stored() bundle.Stored {
	return bundle.Stored{ID: r.id(), Namespace: r.ns, Signers: r.signers, Load: func() ([]byte, error) { return r.raw, nil }}
}

func frame(chunks ...[]byte) []byte {
	var out []byte
	for _, c := range chunks {
		out = binary.BigEndian.AppendUint32(out, uint32(len(c))) //nolint:gosec // G115: a document of the corpus, far under 4 GiB
		out = append(out, c...)
	}
	return out
}

func entry(raw []byte, sigs [][]byte) []byte { return slices.Concat(frame(raw), frame(frame(sigs...))) }

func (r carryRecord) entry() []byte { return entry(r.raw, r.sigs) }

func (c *carryKit) baseEntries(s *carryScene, servers []string) []byte {
	var out []byte
	for _, srv := range servers {
		var sigs [][]byte
		for _, name := range s.baseKeys {
			sig, err := sshsig.Sign(c.signer(name), bundle.NamespaceGrants, s.baseRaw[srv])
			c.keep(err)
			sigs = append(sigs, sig)
		}
		out = append(out, entry(s.baseRaw[srv], sigs)...)
	}
	return out
}

func ownerPair(scope string, add []bundle.Target, retire []string) bundle.Revocation {
	return bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: scope, TS: carryPairTS, Add: bundle.NewList(add...), Retire: bundle.NewList(retire...),
	}
}

func (c *carryKit) pairFrame(p bundle.Revocation) []byte {
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, p)
	c.keep(err)
	d := document(bundle.NamespaceRevokeOwner, raw)
	return frame(d.Data, d.Msg)
}

type carryRequest struct {
	scene       *carryScene
	bundles     map[string]bundle.Grants
	baseServers []string
	entries     []carryRecord
	pairs       []bundle.Revocation
	agents      bool
	order       func(entries, pairs [][]byte) [][]byte
	drops       func(id string, retire bool, i int) bool
}

func (c *carryKit) row(id, want string, r carryRequest, judged bool) signerRow {
	publish := signer.Publish{Policy: r.scene.policy, KeyList: r.scene.keyList}
	for _, srv := range r.scene.nextServers {
		if g, ok := r.bundles[srv]; ok {
			publish.Bundles = append(publish.Bundles, c.bundle(g))
		}
	}
	var entries, pairs [][]byte
	var stored []bundle.Stored
	for _, e := range r.entries {
		entries = append(entries, e.entry())
		stored = append(stored, e.stored())
	}
	for _, p := range r.pairs {
		pairs = append(pairs, c.pairFrame(p))
	}
	order := r.order
	if order == nil {
		order = func(entries, pairs [][]byte) [][]byte { return slices.Concat(entries, pairs) }
	}
	row := signerRow{
		id: id, argv: []string{"sign-publish"}, want: want, baseline: r.scene.headRaw,
		stdin: slices.Concat(publish.Stdin(), slices.Concat(order(entries, pairs)...)),
		bases: c.baseEntries(r.scene, r.baseServers),
	}
	if want == testvectors.Refuse {
		row.reason, row.answer = reasonCarry, answerPair
	}
	if judged {
		row.carry = &carryJudgement{in: c.carryInput(r, stored), pairs: r.pairs, drops: r.drops, agents: r.agents}
	}
	return row
}

func (c *carryKit) carryInput(r carryRequest, stored []bundle.Stored) bundle.CarryInput {
	in := bundle.CarryInput{Change: policydoc.CarryFor(r.scene.head, r.scene.next), Records: stored}
	for _, srv := range r.scene.nextServers {
		s := bundle.CarryServer{Name: srv, InHead: slices.Contains(carryServers, srv), InNext: true}
		if next, ok := r.bundles[srv]; ok {
			s.Next, s.Bundled = &next, true
		}
		if slices.Contains(r.baseServers, srv) {
			base := r.scene.bases[srv]
			s.Head = &base
			if s.Next == nil {
				s.Next = &base
			}
		}
		in.Servers = append(in.Servers, s)
	}
	return in
}

func (c *carryKit) carryRows() []signerRow {
	owner := c.scene([]string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	threshold2 := c.scene([]string{"laptop", "tablet", "phone"}, []string{"laptop", "tablet", "phone"}, 2, "tablet", "phone")

	keyEntry := func(name string) bundle.Target { return bundle.Target{Key: c.line(name)} }
	target := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS, Add: bundle.NewList(keyEntry("stolen-target")),
	}, "phone")
	listedRev := bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 1,
		Add: bundle.NewList(keyEntry("stolen-listed")), Retire: bundle.NewList(target.id()),
	}
	listed := c.record(bundle.KindRevokeOwner, listedRev, "tablet")
	entryPair := ownerPair("tenant", []bundle.Target{keyEntry("stolen-listed")}, nil)
	retirePair := ownerPair("tenant", nil, []string{target.id()})

	principal := bundle.Target{CA: owner.next.RoutineCA, Principal: carryPrincipal}
	narrowing := func(signers ...string) carryRecord {
		return c.record(bundle.KindRevokeNarrowing, bundle.Revocation{
			Tenant: signerTenant, Role: "narrowing", Scope: "tenant", TS: carryRecordTS, Add: bundle.NewList(principal),
		}, signers...)
	}
	principalPair := ownerPair("tenant", []bundle.Target{principal}, nil)

	db1Listed := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 2, Add: bundle.NewList(keyEntry("stolen-db1")),
	}, "tablet")
	serverPair := ownerPair("server:db1", []bundle.Target{keyEntry("stolen-db1")}, nil)

	grown := c.sceneWith(sceneAgents{}, []string{carryNewServer}, []string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	unsigned := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "server:" + carryNewServer, TS: carryRecordTS + 3, Add: bundle.NewList(keyEntry("stolen-unsigned")),
	}, "stranger")
	unsignedPair := ownerPair("server:"+carryNewServer, []bundle.Target{keyEntry("stolen-unsigned")}, nil)

	badSignature := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 4, Add: bundle.NewList(keyEntry("stolen-bad-signature")),
	}, "tablet")
	wrong, err := sshsig.Sign(c.signer("phone"), bundle.NamespaceRevokeOwner, listed.raw)
	c.keep(err)
	badSignature.sigs = append(badSignature.sigs, wrong)
	phone := []ssh.PublicKey{c.signer("phone").PublicKey()}
	if _, err := sshsig.Verify(phone, bundle.NamespaceRevokeOwner, badSignature.raw, wrong); err == nil {
		c.keep(errors.New("the bad trusted signature of the carry row verifies over its record, so the row would pass"))
	}
	if _, err := sshsig.Verify(phone, bundle.NamespaceRevokeOwner, listed.raw, wrong); err != nil {
		c.keep(fmt.Errorf("the bad trusted signature of the carry row does not verify over the bytes that it signed: %w", err))
	}

	request := func(s *carryScene, entries []carryRecord, pairs ...bundle.Revocation) carryRequest {
		return carryRequest{scene: s, bundles: s.bundles, baseServers: carryServers, entries: entries, pairs: pairs}
	}
	listedAndTarget := []carryRecord{listed, target}
	with := func(r carryRequest, edit func(*carryRequest)) carryRequest {
		r.bundles = maps.Clone(r.bundles)
		edit(&r)
		return r
	}

	promoted := func(r *carryRequest) {
		g := r.bundles["db1"]
		g.Accounts = ents(
			bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{RoutinePrincipals: bundle.NewList(carryPrincipal), AdminPrincipals: bundle.NewList(carryPrincipal)}},
			bundle.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("ops@db1")}},
		)
		r.bundles["db1"] = g
	}

	dropsEntry := func(id string, retire bool, i int) bool { return id == listed.id() && !retire && i == 0 }
	narrowed := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 5, Add: bundle.NewList(keyEntry("stolen-narrowed")),
	}, "tablet")
	endsOnWeb1 := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "server:web1", TS: carryRecordTS + 6, Retire: bundle.NewList(narrowed.id()),
	}, "tablet")
	narrowedPairs := []bundle.Revocation{
		ownerPair("server:db1", []bundle.Target{keyEntry("stolen-narrowed")}, nil),
		ownerPair("server:web1", nil, []string{narrowed.id()}),
	}

	readRecord := c.record(bundle.KindRevokeAgent, bundle.Revocation{
		Tenant: signerTenant, Role: "agent", Scope: "tenant", TS: carryRecordTS + 7, Add: bundle.NewList(keyEntry("stolen-read")),
	}, "read-old")
	freeing := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 8,
		Add: bundle.NewList(keyEntry("stolen-freeing")), Retire: bundle.NewList(readRecord.id()),
	}, "tablet")
	dropsFreeing := func(id string, _ bool, _ int) bool { return id == freeing.id() }

	agentKeys := map[string]string{"ci": "agent-ci", "deploy": "agent-deploy"}
	agents := c.sceneWith(sceneAgents{head: agentKeys}, nil, []string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	kept := c.sceneWith(sceneAgents{head: agentKeys, next: map[string]string{"ci": "agent-ci-rotated"}},
		nil, []string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	stays := c.sceneWith(sceneAgents{head: agentKeys, next: map[string]string{"ci": "agent-ci"}},
		nil, []string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	withoutAgents := func(r *carryRequest) {
		for srv, g := range r.bundles {
			g.Agents = bundle.Entries[bundle.Agent]{}
			r.bundles[srv] = g
		}
	}
	reaching := c.sceneWith(sceneAgents{head: agentKeys, reaching: []string{"db1"}},
		nil, []string{"laptop", "tablet", "phone"}, []string{"laptop", "phone"}, 1, "phone")
	agentListed := c.record(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: signerTenant, Role: "owner", Scope: "tenant", TS: carryRecordTS + 9, Add: bundle.NewList(keyEntry("stolen-agent-listed")),
	}, "tablet")
	agentEntryPair := ownerPair("tenant", []bundle.Target{keyEntry("stolen-agent-listed")}, nil)
	agentTargets := []bundle.Target{keyEntry("agent-ci"), keyEntry("agent-deploy")}
	agentsPair := ownerPair("tenant", agentTargets, nil)
	agentRequest := func(s *carryScene, pairs ...bundle.Revocation) carryRequest {
		return request(s, []carryRecord{agentListed}, pairs...)
	}
	agentsRetire := ownerPair("tenant", agentTargets, []string{agentListed.id()})

	return []signerRow{
		c.row("sign-publish-accept-carry-listed-record-entry-and-retire-pairs", testvectors.Accept, request(owner, listedAndTarget, entryPair, retirePair), true),
		c.row("sign-publish-accept-carry-server-pair-for-listed-entry", testvectors.Accept,
			with(request(owner, []carryRecord{db1Listed}, serverPair), func(r *carryRequest) { r.baseServers = []string{"db1"} }), true),
		c.row("sign-publish-accept-carry-headline-dropped-carried-entry", testvectors.Accept,
			with(request(owner, listedAndTarget, retirePair), func(r *carryRequest) { r.drops = dropsEntry }), true),
		c.row("sign-publish-accept-carry-headline-kept-narrowed-tenant-entry", testvectors.Accept,
			request(owner, []carryRecord{narrowed, endsOnWeb1}, narrowedPairs...), true),
		c.row("sign-publish-accept-carry-headline-lapsing-retire", testvectors.Accept,
			with(request(owner, []carryRecord{freeing, readRecord}), func(r *carryRequest) { r.drops = dropsFreeing }), true),
		c.row("sign-publish-refuse-carry-entry-no-listed-record-holds", testvectors.Refuse,
			request(owner, listedAndTarget, ownerPair("tenant", []bundle.Target{keyEntry("stolen-unlisted")}, nil), retirePair), true),
		c.row("sign-publish-refuse-carry-pair-holds-add-and-retire", testvectors.Refuse,
			request(owner, listedAndTarget, ownerPair("tenant", []bundle.Target{keyEntry("stolen-listed")}, []string{target.id()})), true),
		c.row("sign-publish-refuse-carry-record-bad-trusted-signature", testvectors.Refuse,
			request(owner, []carryRecord{listed, badSignature, target}, entryPair, retirePair), false),
		c.row("sign-publish-refuse-carry-record-pair-at-threshold-2", testvectors.Refuse,
			request(threshold2, []carryRecord{narrowing("narrowing-old")}, principalPair), true),
		c.row("sign-publish-refuse-carry-entry-after-record-pair", testvectors.Refuse,
			with(request(owner, listedAndTarget, entryPair, retirePair), func(r *carryRequest) {
				r.order = func(entries, pairs [][]byte) [][]byte { return [][]byte{entries[0], pairs[0], entries[1], pairs[1]} }
			}), false),
		c.row("sign-publish-refuse-carry-tenant-pair-base-missing", testvectors.Refuse,
			with(request(owner, listedAndTarget, entryPair, retirePair), func(r *carryRequest) { r.baseServers = []string{"db1"} }), true),
		c.row("sign-publish-refuse-carry-entry-on-principal-bundle-makes-admin", testvectors.Refuse,
			with(request(owner, []carryRecord{narrowing("narrowing-old")}, principalPair), promoted), true),
		c.row("sign-publish-refuse-carry-listed-record-no-dropped-signature", testvectors.Refuse,
			request(grown, []carryRecord{unsigned}, unsignedPair), true),

		c.row("sign-publish-accept-carry-agents-pair-after-entry-pair", testvectors.Accept,
			with(agentRequest(agents, agentEntryPair, agentsPair), func(r *carryRequest) { r.agents = true }), true),
		c.row("sign-publish-refuse-carry-agents-pair-not-last", testvectors.Refuse,
			agentRequest(agents, agentsPair, agentEntryPair), true),
		c.row("sign-publish-refuse-carry-agents-pair-entry-on-no-agents-key", testvectors.Refuse,
			agentRequest(agents, agentEntryPair, ownerPair("tenant", append(slices.Clone(agentTargets), keyEntry("stolen-not-an-agent")), nil)), true),
		c.row("sign-publish-refuse-carry-agents-pair-bundle-lists-agent", testvectors.Refuse,
			agentRequest(kept, agentEntryPair, agentsPair), true),
		c.row("sign-publish-refuse-carry-agents-pair-policy-keeps-agent", testvectors.Refuse,
			with(agentRequest(stays, agentEntryPair, agentsPair), withoutAgents), true),
		c.row("sign-publish-refuse-carry-agents-pair-server-without-bundle", testvectors.Refuse,
			with(agentRequest(reaching, agentEntryPair, agentsPair), func(r *carryRequest) { delete(r.bundles, "web1") }), true),
		c.row("sign-publish-refuse-carry-agents-pair-server-scope", testvectors.Refuse,
			agentRequest(agents, agentEntryPair, ownerPair("server:db1", agentTargets, nil)), true),
		c.row("sign-publish-refuse-carry-agents-pair-holds-retire", testvectors.Refuse,
			agentRequest(agents, agentEntryPair, agentsRetire), true),
	}
}
