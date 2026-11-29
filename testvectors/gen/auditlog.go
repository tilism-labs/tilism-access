package main

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const auditFamily = "auditlog"

const auditOtherTenant = "00000000-0000-4000-8000-00000000000b"

// auditHeadKeys are the fixed keys that every head case is verified under. ed25519-other is outside them.
var auditHeadKeys = []string{"ed25519", "ecdsa-p256"}

const (
	auditKeysFile = "audit-head-keys.txt"
	auditKeysRole = "keys"
)

type auditRun struct {
	id, reason string
	rows       []string
}

type auditHead struct {
	id, reason        string
	names, signer, ns string
	payload           []byte
}

type auditKit struct {
	err  error
	rows map[string][]byte
}

func (k *auditKit) fail(err error) {
	if k.err == nil && err != nil {
		k.err = err
	}
}

func (k *auditKit) put(name string, raw []byte) string {
	k.rows[name] = raw
	return name
}

func (k *auditKit) row(r auditlog.Row) []byte {
	raw, err := auditlog.EncodeRow(r)
	k.fail(err)
	return raw
}

func (k *auditKit) unchecked(r auditlog.Row) []byte {
	raw, err := canon.Encode(&r)
	k.fail(err)
	return raw
}

func (k *auditKit) swap(raw []byte, old, new string) []byte {
	if n := bytes.Count(raw, []byte(old)); n != 1 {
		k.fail(fmt.Errorf("the bytes hold %q %d times, want once", old, n))
		return nil
	}
	return bytes.Replace(raw, []byte(old), []byte(new), 1)
}

func (k *auditKit) withClear(r auditlog.Row, edit func([]bundle.Entry[string]) []bundle.Entry[string]) auditlog.Row {
	var members []bundle.Entry[string]
	for m := range r.Clear.All() {
		members = append(members, m)
	}
	clear, err := bundle.NewEntries(edit(members)...)
	k.fail(err)
	r.Clear = clear
	return r
}

func setMember(name, value string) func([]bundle.Entry[string]) []bundle.Entry[string] {
	return func(members []bundle.Entry[string]) []bundle.Entry[string] {
		for i := range members {
			if members[i].Name == name {
				members[i].Value = value
			}
		}
		return members
	}
}

// overCap is a row of a kind that auditlog.md does not list, padded to 131,073 bytes, 1 over a row's cap. A listed
// kind's limits keep a row under the cap, so only such a clear can pass it.
func (k *auditKit) overCap(r auditlog.Row) []byte {
	pad := func(n int) []byte {
		clear, err := bundle.NewEntries(bundle.Entry[string]{Name: "pad", Value: strings.Repeat("a", n)})
		k.fail(err)
		r.Clear = clear
		return k.unchecked(r)
	}
	r.Kind = "note"
	raw := pad(auditlog.MaxRow + 1 - len(pad(0)))
	if len(raw) != auditlog.MaxRow+1 {
		k.fail(fmt.Errorf("the row over the cap has %d bytes, want %d", len(raw), auditlog.MaxRow+1))
	}
	return raw
}

func offByOne(hash string) string {
	if hash[0] == '0' {
		return "1" + hash[1:]
	}
	return "0" + hash[1:]
}

func auditCases() (map[string][]byte, []auditRun, []auditHead, error) {
	k := &auditKit{rows: map[string][]byte{}}
	issued, err := auditlog.EncodeCertIssued(auditlog.CertIssued{
		CA: "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M", Cert: strings.Repeat("5e", 32), CertFP: "SHA256:" + strings.Repeat("A", 43),
		KeyID: "agent-m", Serial: 42, ValidAfter: 1_700_000_000, ValidBefore: 1_700_003_600,
	})
	k.fail(err)
	first := auditlog.Row{
		Actor: "agent-m", Clear: issued, Detail: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", ID: "0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b",
		Kind: auditlog.KindCertIssued, PrevHash: auditlog.GenesisHash, Seq: 1, Tenant: testvectors.AuditTenant, TS: 1_700_000_000_123_456,
	}
	raw1 := k.row(first)
	second := auditlog.Row{
		Actor: "owner", Detail: "AAECAw==", ID: "3c9a1f2e-5b7d-4c6e-8f01-2a3b4c5d6e7f", Kind: "policy.published",
		PrevHash: auditlog.HashRow(raw1), Seq: 2, Tenant: testvectors.AuditTenant, TS: first.TS,
	}
	raw2 := k.row(second)
	third := auditlog.Row{
		Actor: "back\\slash \b\f\r\t / \x7f end", Detail: "f4Av", ID: "0d9e3a5c-7b61-4f0a-8c2d-5e1f9a3b7c42", Kind: "revoke",
		PrevHash: auditlog.HashRow(raw2), Seq: 3, Tenant: testvectors.AuditTenant, TS: 1_700_000_060_000_000,
	}
	chain := []string{k.put("1", raw1), k.put("2", raw2), k.put("3", k.row(third))}

	alone := func(id, reason string, raw []byte) auditRun {
		return auditRun{id: id, reason: reason, rows: []string{k.put(id, raw)}}
	}
	after := func(id, reason string, edit func(*auditlog.Row)) auditRun {
		r := second
		edit(&r)
		return auditRun{id: id, reason: reason, rows: []string{chain[0], k.put(id, k.row(r))}}
	}
	member := func(edit func([]bundle.Entry[string]) []bundle.Entry[string]) []byte {
		return k.unchecked(k.withClear(first, edit))
	}
	unlisted := second
	unlisted.Kind = "note"
	unlisted.Clear, err = bundle.NewEntries(bundle.Entry[string]{Name: "principal", Value: "deploy"})
	k.fail(err)
	const unlistedID = "row-accept-clear-on-unlisted-kind"
	runs := []auditRun{
		{id: "row-accept-chain-of-3", rows: chain},
		{id: unlistedID, rows: []string{chain[0], k.put(unlistedID, k.unchecked(unlisted))}},
		alone("row-refuse-not-canonical", "NotCanonical", k.swap(raw1, `"actor":"agent-m"`, `"actor": "agent-m"`)),
		alone("row-refuse-over-131072-bytes", "Limit", k.overCap(first)),
		alone("row-refuse-detail-without-padding", "Limit", k.unchecked(func(r auditlog.Row) auditlog.Row {
			r.Detail = strings.TrimRight(r.Detail, "=")
			return r
		}(first))),
		alone("row-refuse-cert-fp-padded", "Limit", member(setMember("cert_fp", "SHA256:"+strings.Repeat("A", 43)+"="))),
		alone("row-refuse-serial-leading-zero", "Limit", member(setMember("serial", "042"))),
		alone("row-refuse-valid-before-not-above-valid-after", "Limit", member(setMember("valid_before", "1700000000"))),
		alone("row-refuse-clear-8th-member", "Clear", member(func(m []bundle.Entry[string]) []bundle.Entry[string] {
			return append(m, bundle.Entry[string]{Name: "principal", Value: "deploy"})
		})),
		alone("row-refuse-clear-6-members", "Clear", member(func(m []bundle.Entry[string]) []bundle.Entry[string] {
			return slices.DeleteFunc(m, func(e bundle.Entry[string]) bool { return e.Name == "serial" })
		})),
		alone("row-refuse-clear-other-member-in-place", "Clear", member(func(m []bundle.Entry[string]) []bundle.Entry[string] {
			for i := range m {
				if m[i].Name == "serial" {
					m[i].Name = "serial_number"
				}
			}
			return m
		})),
		alone("row-refuse-clear-member-twice", "NotCanonical", k.swap(raw1, `"serial":"42"`, `"serial":"42","serial":"42"`)),
		after("row-refuse-seq-gap", "Seq", func(r *auditlog.Row) { r.Seq = 3 }),
		after("row-refuse-prev-hash-mismatch", "PrevHash", func(r *auditlog.Row) { r.PrevHash = offByOne(r.PrevHash) }),
		after("row-refuse-ts-backward", "TS", func(r *auditlog.Row) { r.TS-- }),
		after("row-refuse-other-tenant", "Tenant", func(r *auditlog.Row) { r.Tenant = auditOtherTenant }),
	}

	hash1 := auditlog.HashRow(raw1)
	example, err := auditlog.EncodeHead(first.Head(hash1))
	k.fail(err)
	ofOther, err := auditlog.EncodeHead(auditlog.Head{Hash: hash1, Seq: first.Seq, Tenant: auditOtherTenant, TS: first.TS})
	k.fail(err)
	outOfOrder := k.swap(example, `{"hash":"`+hash1+`","seq":1,`, `{"seq":1,"hash":"`+hash1+`",`)
	const ns = auditlog.Namespace
	heads := []auditHead{
		{id: "head-accept-spec-example", names: "ed25519", signer: "ed25519", ns: ns, payload: example},
		{id: "head-refuse-other-namespace", reason: "HeadNamespace", names: "ed25519", signer: "ed25519", ns: hostreport.NamespaceApplied, payload: example},
		{id: "head-refuse-key-outside-set", reason: "HeadKey", names: "ed25519-other", signer: "ed25519-other", ns: ns, payload: example},
		{id: "head-refuse-signed-by-another-key", reason: "HeadKey", names: "ed25519", signer: "ecdsa-p256", ns: ns, payload: example},
		{id: "head-refuse-not-canonical", reason: "HeadPayload", names: "ed25519", signer: "ed25519", ns: ns, payload: outOfOrder},
		{id: "head-refuse-other-tenant", reason: "Tenant", names: "ed25519", signer: "ed25519", ns: ns, payload: ofOther},
	}
	if k.err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", auditFamily, k.err)
	}
	return k.rows, runs, heads, nil
}

func (g *gen) auditlog(ctx context.Context) ([]*rec, error) {
	recs, err := g.existing(auditFamily)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range recs {
		have[r.id] = true
	}
	rows, runs, heads, err := auditCases()
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		if have[run.id] {
			continue
		}
		r, err := run.rec(rows)
		if err != nil {
			return nil, err
		}
		for _, name := range run.rows {
			g.writes[auditFamily+"/row/"+name+".json"] = rows[name]
		}
		recs = append(recs, r)
	}
	heads = slices.DeleteFunc(heads, func(h auditHead) bool { return have[h.id] })
	if len(heads) == 0 {
		return recs, nil
	}
	added, err := g.auditHeads(ctx, heads)
	if err != nil {
		return nil, err
	}
	return append(recs, added...), nil
}

func (run auditRun) rec(rows map[string][]byte) (*rec, error) {
	files := map[string]string{}
	raw := make([][]byte, len(run.rows))
	for i, name := range run.rows {
		files[testvectors.AuditRowRole(i+1)] = "row/" + name + ".json"
		raw[i] = rows[name]
	}
	from := auditlog.Head{Hash: auditlog.GenesisHash, Tenant: testvectors.AuditTenant}
	_, _, err := auditlog.Chain(from, raw)
	r := &rec{id: run.id, reason: run.reason, source: testvectors.SourceAuthored, files: files}
	switch {
	case run.reason == "" && err != nil:
		return nil, fmt.Errorf("case %s is declared to be accepted: %w", run.id, err)
	case run.reason == "":
		r.want = testvectors.Accept
		for _, row := range raw {
			r.hashes = append(r.hashes, auditlog.HashRow(row))
		}
		return r, nil
	case err == nil:
		return nil, fmt.Errorf("case %s is declared to give the reason %q, and Chain accepts it", run.id, run.reason)
	}
	if _, _, err := auditlog.Chain(from, raw[:len(raw)-1]); err != nil {
		return nil, fmt.Errorf("case %s: the rows before the one that it refuses are refused too: %w", run.id, err)
	}
	r.want = testvectors.Refuse
	return r, nil
}

func (g *gen) auditHeads(ctx context.Context, heads []auditHead) ([]*rec, error) {
	v, err := g.ciVersion(auditFamily)
	if err != nil {
		return nil, err
	}
	var keys []byte
	for _, name := range auditHeadKeys {
		_, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		keys = append(append(keys, bytes.TrimSpace(pub)...), '\n')
	}
	g.writes[auditFamily+"/"+auditKeysFile] = keys
	var (
		mu    sync.Mutex
		added []*rec
		tasks []func(context.Context) error
	)
	for _, h := range heads {
		priv, pub, err := g.readKey(h.signer)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, func(ctx context.Context) error {
			sig, err := g.sign(ctx, v, h.signer, priv, pub, h.payload, h.ns, "sha512")
			if err != nil {
				return fmt.Errorf("case %s: %w", h.id, err)
			}
			signer, err := sshsig.ParseKeys([]string{string(pub)})
			if err != nil {
				return err
			}
			if _, err := sshsig.Verify(signer, h.ns, h.payload, sig); err != nil {
				return fmt.Errorf("case %s: Go does not accept the signature that ssh-keygen made: %w", h.id, err)
			}
			want := testvectors.Accept
			if h.reason != "" {
				want = testvectors.Refuse
			}
			mu.Lock()
			defer mu.Unlock()
			added = append(added, &rec{id: h.id, namespace: h.ns, reason: h.reason, source: testvectors.SourceSSHKeygen, want: want,
				files: map[string]string{"pub": "../keys/" + h.names + ".pub", "msg": "msg/" + h.id + ".json", "sig": "sig/" + h.id + ".sig", auditKeysRole: auditKeysFile},
				msg:   h.payload, sig: sig})
			return nil
		})
	}
	if err := g.each(ctx, tasks); err != nil {
		return nil, err
	}
	for _, r := range added {
		g.writes[auditFamily+"/"+r.files["msg"]] = r.msg
		g.writes[auditFamily+"/"+r.files["sig"]] = r.sig
	}
	return added, nil
}
