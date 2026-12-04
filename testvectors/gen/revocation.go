package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	revAdmin      = "ed25519"
	revSync       = "ed25519-other"
	revNarrowing1 = "rsa-2048"
	revNarrowing2 = "ed25519-other"
)

const (
	revHost    = "s2"
	revMark    = 1_800_000_000
	revExpires = 2_000_000_000
)

var revAud = tenantID + " https://coordinator.example.com:8443 sha256:" + strings.Repeat("ab", 32)

type revObject struct {
	raw       []byte
	namespace string
	signers   []string
}

type revActive struct {
	record string
	index  uint64
}

// revStep declares a step and its want. Its digest is computed from set by the records digest rule and not by
// bundle.DigestOf, so that each case checks DigestOf and does not copy its answer.
type revStep struct {
	op, document, nonce, proof string
	mark, now                  int64
	records                    []string
	active                     []revActive
	set                        []string
	verdict                    string
	check                      uint64
}

type revScenario struct {
	id, threat                 string
	documents, records, proofs map[string]revObject
	steps                      []revStep
}

// revKit keeps the first error and goes on with empty bytes after it, so that each scenario reads as what it holds.
type revKit struct {
	err   error
	lines map[string]string
}

func (k *revKit) fail(err error) {
	if k.err == nil && err != nil {
		k.err = err
	}
}

func (k *revKit) grants(version uint64, previous []byte, narrowing string, sync bool) revObject {
	g := bundle.Grants{
		Tenant: tenantID, Server: revHost, Version: version, Expires: revExpires,
		AdminKeys: bundle.NewList(k.lines[revAdmin]), AdminThreshold: 1, RoutineCA: seedKey(5), NarrowingKey: k.lines[narrowing],
	}
	if previous != nil {
		g.Previous = bundle.RecordID(previous)
	}
	if sync {
		g.SyncKeys = bundle.NewList(k.lines[revSync])
	}
	_, raw, err := bundle.NewGrantsDraft(g)
	k.fail(err)
	return revObject{raw: raw, namespace: bundle.NamespaceGrants, signers: []string{revAdmin}}
}

func (k *revKit) record(kind bundle.Kind, namespace, signer string, rev bundle.Revocation) revObject {
	rev.Tenant, rev.Scope = tenantID, "server:"+revHost
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	k.fail(err)
	return revObject{raw: raw, namespace: namespace, signers: []string{signer}}
}

func (k *revKit) owner(ts uint64, add []bundle.Target, retire ...[]byte) revObject {
	var ids []string
	for _, r := range retire {
		ids = append(ids, bundle.RecordID(r))
	}
	rev := bundle.Revocation{Role: "owner", TS: ts, Add: bundle.NewList(add...)}
	if len(ids) > 0 {
		rev.Retire = bundle.NewList(ids...)
	}
	return k.record(bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, revAdmin, rev)
}

func (k *revKit) proof(head []byte, version uint64, nonce string, set ...[]byte) revObject {
	digest, _ := revDigest(set...)
	_, raw, err := bundle.NewSyncProofDraft(bundle.SyncProof{
		Aud: revAud, HeadHash: bundle.RecordID(head), HeadVersion: version, Host: revHost, Nonce: nonce, Records: digest, TS: revMark,
	})
	k.fail(err)
	return revObject{raw: raw, namespace: bundle.NamespaceSync, signers: []string{revSync}}
}

// revDigest is the records digest of the records raw: "sha256:" and the SHA-256 of their IDs as raw 32-byte values in
// ascending order, then their count as an 8-byte big-endian integer, and the count.
func revDigest(raw ...[]byte) (string, uint64) {
	ids := make([][]byte, 0, len(raw))
	for _, r := range raw {
		sum := sha256.Sum256(r)
		ids = append(ids, sum[:])
	}
	slices.SortFunc(ids, bytes.Compare)
	h := sha256.New()
	for _, id := range ids {
		h.Write(id)
	}
	n := uint64(len(ids))
	h.Write(binary.BigEndian.AppendUint64(nil, n))
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n
}

func serial(n uint64) bundle.Target {
	return bundle.Target{CA: seedKey(5), Serial: n, NotAfter: revExpires}
}

var (
	revNonce1 = strings.Repeat("1", 64)
	revNonce2 = strings.Repeat("2", 64)
	revNonce3 = strings.Repeat("3", 64)
)

func revScenarios(lines map[string]string) ([]revScenario, error) {
	k := &revKit{lines: lines}
	none := []revActive{}
	mark := revStep{op: testvectors.OpMark, mark: revMark, active: none}

	// stale: a proof answers 1 of the host's last 2 report nonces, so after 3 reports the first is refused and the second
	// syncs.
	staleDoc := k.grants(1, nil, revNarrowing1, true)
	stale := revScenario{id: "stale-old-nonce", threat: "stale",
		documents: map[string]revObject{"d1": staleDoc},
		proofs: map[string]revObject{
			"oldest": k.proof(staleDoc.raw, 1, revNonce1),
			"second": k.proof(staleDoc.raw, 1, revNonce2),
		},
		steps: []revStep{
			mark,
			{op: testvectors.OpApply, document: "d1", active: none},
			{op: testvectors.OpReport, nonce: revNonce1, active: none},
			{op: testvectors.OpReport, nonce: revNonce2, active: none},
			{op: testvectors.OpReport, nonce: revNonce3, active: none},
			{op: testvectors.OpProof, proof: "oldest", now: revMark, active: none, verdict: testvectors.Refuse, check: 2},
			{op: testvectors.OpProof, proof: "second", now: revMark, active: none, verdict: testvectors.VerdictSync},
		},
	}

	// withheld: the coordinator's set is r1 and r2 and the host holds r1, so the coordinator's digest is no sync and the
	// host's own is.
	heldDoc := k.grants(1, nil, revNarrowing1, true)
	r1, r2 := k.owner(revMark, []bundle.Target{serial(1)}), k.owner(revMark, []bundle.Target{serial(2)})
	withheld := revScenario{id: "withheld-host-loses", threat: "withheld",
		documents: map[string]revObject{"d1": heldDoc},
		records:   map[string]revObject{"r1": r1, "r2": r2},
		proofs: map[string]revObject{
			"coordinator": k.proof(heldDoc.raw, 1, revNonce1, r1.raw, r2.raw),
			"host":        k.proof(heldDoc.raw, 1, revNonce1, r1.raw),
		},
		steps: []revStep{
			mark,
			{op: testvectors.OpApply, document: "d1", active: none},
			{op: testvectors.OpReceive, records: []string{"r1"}, active: []revActive{{"r1", 0}}, set: []string{"r1"}},
			{op: testvectors.OpReport, nonce: revNonce1, active: []revActive{{"r1", 0}}, set: []string{"r1"}},
			{op: testvectors.OpProof, proof: "coordinator", now: revMark, active: []revActive{{"r1", 0}}, set: []string{"r1"}, verdict: testvectors.Refuse, check: 5},
			{op: testvectors.OpProof, proof: "host", now: revMark, active: []revActive{{"r1", 0}}, set: []string{"r1"}, verdict: testvectors.VerdictSync},
		},
	}

	// replay: o1 retires r1 by its ID, so r1's bytes again stay retired, and r1's entry with another ts is a new record
	// that acts.
	r1Again := k.owner(revMark, []bundle.Target{serial(7)})
	replay := revScenario{id: "replay-retired", threat: "replay",
		documents: map[string]revObject{"d1": k.grants(1, nil, revNarrowing1, false)},
		records: map[string]revObject{
			"r1":     r1Again,
			"o1":     k.owner(revMark, nil, r1Again.raw),
			"r1-new": k.owner(revMark+1, []bundle.Target{serial(7)}),
		},
		steps: []revStep{
			mark,
			{op: testvectors.OpApply, document: "d1", active: none},
			{op: testvectors.OpReceive, records: []string{"r1"}, active: []revActive{{"r1", 0}}, set: []string{"r1"}},
			{op: testvectors.OpReceive, records: []string{"o1"}, active: none, set: []string{"o1"}},
			{op: testvectors.OpReceive, records: []string{"r1"}, active: none, set: []string{"o1"}},
			{op: testvectors.OpReceive, records: []string{"r1-new"}, active: []revActive{{"r1-new", 0}}, set: []string{"o1", "r1-new"}},
		},
	}

	rotD1 := k.grants(1, nil, revNarrowing1, false)
	rotation := revScenario{id: "rotate-narrowing", threat: "rotation",
		documents: map[string]revObject{"d1": rotD1, "d2": k.grants(2, rotD1.raw, revNarrowing2, false)},
		records: map[string]revObject{
			"r":  k.record(bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, revNarrowing1, bundle.Revocation{Role: "narrowing", TS: revMark, Add: bundle.NewList(serial(9))}),
			"r2": k.owner(revMark+1, []bundle.Target{serial(9)}),
		},
		steps: []revStep{
			mark,
			{op: testvectors.OpApply, document: "d1", active: none},
			{op: testvectors.OpReceive, records: []string{"r"}, active: []revActive{{"r", 0}}, set: []string{"r"}},
			{op: testvectors.OpApply, document: "d2", active: []revActive{{"r", 0}}},
			{op: testvectors.OpReceive, records: []string{"r2"}, active: []revActive{{"r", 0}, {"r2", 0}}, set: []string{"r2"}},
			{op: testvectors.OpFreshHost, active: []revActive{{"r2", 0}}, set: []string{"r2"}},
		},
	}
	if k.err != nil {
		return nil, fmt.Errorf("%s: %w", testvectors.RevocationFamily, k.err)
	}
	return []revScenario{stale, withheld, replay, rotation}, nil
}

func (g *gen) revocationCases(ctx context.Context) ([]testvectors.RevocationEntry, error) {
	cases, err := g.existingRevocationCases()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, e := range cases {
		have[e.ID] = true
	}
	lines := map[string]string{}
	for _, name := range []string{revAdmin, revSync, revNarrowing1, revNarrowing2} {
		_, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		lines[name] = strings.TrimSpace(string(pub))
	}
	scenarios, err := revScenarios(lines)
	if err != nil {
		return nil, err
	}
	scenarios = slices.DeleteFunc(scenarios, func(s revScenario) bool { return have[s.id] })
	if len(scenarios) == 0 {
		return cases, nil
	}
	v, err := g.ciVersion(testvectors.RevocationFamily)
	if err != nil {
		return nil, err
	}
	var (
		mu    sync.Mutex
		sigs  = map[string][]byte{}
		tasks []func(context.Context) error
	)
	for _, s := range scenarios {
		for name, o := range s.objects() {
			for _, signer := range o.signers {
				priv, pub, err := g.readKey(signer)
				if err != nil {
					return nil, err
				}
				tasks = append(tasks, func(ctx context.Context) error {
					sig, err := g.sign(ctx, v, signer, priv, pub, o.raw, o.namespace, "sha512")
					if err != nil {
						return fmt.Errorf("case %s, %s: %w", s.id, name, err)
					}
					keys, err := sshsig.ParseKeys([]string{string(pub)})
					if err != nil {
						return err
					}
					if _, err := sshsig.Verify(keys, o.namespace, o.raw, sig); err != nil {
						return fmt.Errorf("case %s, %s: Go does not accept the signature that ssh-keygen made: %w", s.id, name, err)
					}
					mu.Lock()
					defer mu.Unlock()
					sigs[s.sigPath(name, signer)] = sig
					return nil
				})
			}
		}
	}
	if err := g.each(ctx, tasks); err != nil {
		return nil, err
	}
	for _, s := range scenarios {
		e, err := s.entry()
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", s.id, err)
		}
		for name, o := range s.objects() {
			g.writes[testvectors.RevocationFamily+"/"+s.msgPath(name)] = o.raw
			for _, signer := range o.signers {
				p := s.sigPath(name, signer)
				g.writes[testvectors.RevocationFamily+"/"+p] = sigs[p]
			}
		}
		cases = append(cases, e)
	}
	return cases, nil
}

func (g *gen) existingRevocationCases() ([]testvectors.RevocationEntry, error) {
	fsys := os.DirFS(g.root)
	if _, err := fs.Stat(fsys, testvectors.RevocationFamily+"/manifest.json"); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	cases, err := testvectors.LoadRevocationFS(fsys)
	if err != nil {
		return nil, err
	}
	out := make([]testvectors.RevocationEntry, len(cases))
	for i, c := range cases {
		out[i] = c.RevocationEntry
	}
	return out, nil
}

func (s revScenario) objects() map[string]revObject {
	all := map[string]revObject{}
	for _, m := range []map[string]revObject{s.documents, s.records, s.proofs} {
		maps.Copy(all, m)
	}
	return all
}

func (s revScenario) msgPath(name string) string { return s.id + "/" + name + ".json" }
func (s revScenario) sigPath(name, signer string) string {
	return s.id + "/" + name + "-by-" + signer + ".sig"
}

func (s revScenario) entry() (testvectors.RevocationEntry, error) {
	if n := len(s.documents) + len(s.records) + len(s.proofs); len(s.objects()) != n {
		return testvectors.RevocationEntry{}, errors.New("2 objects share a name")
	}
	objects := func(m map[string]revObject, namespaced bool) (canon.Entries[testvectors.RevocationObject], error) {
		var pairs []canon.Entry[testvectors.RevocationObject]
		for name, o := range m {
			var sigs []string
			for _, signer := range o.signers {
				sigs = append(sigs, s.sigPath(name, signer))
			}
			obj := testvectors.RevocationObject{Msg: s.msgPath(name), Sigs: canon.NewList(sigs...)}
			if namespaced {
				obj.Namespace = o.namespace
			}
			pairs = append(pairs, canon.Entry[testvectors.RevocationObject]{Name: name, Value: obj})
		}
		return canon.NewEntries(pairs...)
	}
	docs, err := objects(s.documents, false)
	if err != nil {
		return testvectors.RevocationEntry{}, err
	}
	recs, err := objects(s.records, true)
	if err != nil {
		return testvectors.RevocationEntry{}, err
	}
	proofs, err := objects(s.proofs, false)
	if err != nil {
		return testvectors.RevocationEntry{}, err
	}
	steps := make([]testvectors.RevocationStep, 0, len(s.steps))
	for i, st := range s.steps {
		want, err := s.want(st)
		if err != nil {
			return testvectors.RevocationEntry{}, fmt.Errorf("step %d: %w", i+1, err)
		}
		steps = append(steps, testvectors.RevocationStep{Document: st.document, Mark: st.mark, Nonce: st.nonce, Now: st.now, Op: st.op,
			Proof: st.proof, Records: canon.NewList(st.records...), Want: want})
	}
	return testvectors.RevocationEntry{Aud: revAud, Documents: docs, Host: revHost, ID: s.id, Proofs: proofs, Records: recs,
		Steps: canon.NewList(steps...), Threat: s.threat}, nil
}

func (s revScenario) want(st revStep) (testvectors.RevocationWant, error) {
	raw := func(name string) ([]byte, error) {
		o, ok := s.records[name]
		if !ok {
			return nil, fmt.Errorf("no record %q", name)
		}
		return o.raw, nil
	}
	var set [][]byte
	for _, name := range st.set {
		r, err := raw(name)
		if err != nil {
			return testvectors.RevocationWant{}, err
		}
		set = append(set, r)
	}
	active := make([]testvectors.RevocationActive, 0, len(st.active))
	for _, a := range st.active {
		r, err := raw(a.record)
		if err != nil {
			return testvectors.RevocationWant{}, err
		}
		active = append(active, testvectors.RevocationActive{ID: bundle.RecordID(r), Index: a.index})
	}
	slices.SortFunc(active, func(a, b testvectors.RevocationActive) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), cmp.Compare(a.Index, b.Index))
	})
	digest, count := revDigest(set...)
	return testvectors.RevocationWant{Active: canon.NewList(active...), Check: st.check, Count: count, Digest: digest, Verdict: st.verdict}, nil
}
