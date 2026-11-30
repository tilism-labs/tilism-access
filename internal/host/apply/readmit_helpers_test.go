package apply

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type readmission struct {
	*rig
	read     ssh.Signer
	agentKey ssh.PublicKey
	ts       uint64
}

func (x *readmission) withRead(g *bundle.Grants) {
	g.ReadKeys = bundle.NewList(line(x.read.PublicKey()))
}
func (x *readmission) withAgent() func(*bundle.Grants) { return withAgent(x.t, x.withRead, x.agentKey) }
func (x *readmission) begin(change func(*bundle.Grants)) verify.Signed {
	first := x.doc(1, "", change, "ops")
	_, _, err := x.apply(Options{}, first)
	must(x.t, err)
	return first
}

func (x *readmission) refuse(n int, why error) []string {
	keep := x.refuser()
	ids := make([]string, n)
	for i := range ids {
		x.ts++
		ids[i] = keep.keep(bundle.KindRevokeAgent, bundle.Revocation{TS: x.ts, Add: bundle.NewList(bundle.Target{Key: line(x.agentKey)})}, why, x.read)
	}
	slices.Sort(ids)
	return ids
}

var floodRecords = min(3*verify.ReadmitBatch, bundle.InForceCap("agent"))

func (x *readmission) flood(n int) (verify.Signed, []string) {
	first := x.begin(x.withRead)
	return first, x.refuse(n, bundle.ErrScope)
}

func (x *readmission) quarantineAtCap() (damaged string) {
	ca := line(signer(x.t, "agent ca").PublicKey())
	for i := range 14 {
		add := make([]bundle.Target, 400)
		for j := range add {
			add[j] = bundle.Target{CA: ca, Serial: uint64(i*400 + j + 1)}
		}
		x.ts++
		in := x.record(bundle.KindRevokeAgent, bundle.Revocation{TS: x.ts, Add: bundle.NewList(add...)}, x.read)
		must(x.t, x.store().KeepRecord(x.t.Context(), in, verify.RecordVerdict{Verdict: verify.Verdict{Outcome: verify.Accepted}, Kept: true,
			Namespace: bundle.NamespaceRevokeAgent, Signers: []ssh.PublicKey{x.read.PublicKey()}}))
		if i == 13 {
			damaged = x.store().RecordPath(bundle.RecordID(in.Raw))
			must(x.t, os.WriteFile(damaged, []byte("{"), 0o600))
		}
	}
	return damaged
}

func (x *readmission) ageAtFirstWrite(d time.Duration) *int {
	n := new(int)
	x.writeFail = func(path string) error {
		if filepath.Base(filepath.Dir(path)) == "records" {
			if *n++; *n == 1 {
				x.clock = x.clock.Add(d)
			}
		}
		return nil
	}
	return n
}

func (x *readmission) marker() string {
	m, _, err := x.store().Readmitting(x.t.Context())
	must(x.t, err)
	return m.After
}

func linesWith(lines []string, text string) int {
	return len(slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return !strings.Contains(l, text) }))
}

func (x *readmission) countWrites(fail ...int) *int {
	n := new(int)
	x.writeFail = func(path string) error {
		if filepath.Base(filepath.Dir(path)) != "records" {
			return nil
		}
		if *n++; slices.Contains(fail, *n) {
			return errFailed
		}
		return nil
	}
	return n
}

func (x *readmission) trace() *[]string {
	got := new([]string)
	x.writeFail = func(path string) error {
		if filepath.Base(filepath.Dir(path)) == "records" {
			*got = append(*got, strings.TrimSuffix(filepath.Base(path), ".json"))
		}
		return nil
	}
	x.onPoint = func(point string) {
		if point == "after-swap" {
			*got = append(*got, "render")
		}
	}
	return got
}

func withAgent(t *testing.T, change func(*bundle.Grants), key ssh.PublicKey) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		change(g)
		agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "laptop", Value: bundle.Agent{Keys: bundle.NewList(line(key))}})
		must(t, err)
		g.Agents = agents
	}
}

func withDelegations(t *testing.T, change func(*bundle.Grants), ds ...bundle.Entry[bundle.Delegation]) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		change(g)
		d, err := bundle.NewEntries(ds...)
		must(t, err)
		g.Delegations = d
	}
}

func delegation(name string, keys ...ssh.Signer) bundle.Entry[bundle.Delegation] {
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = line(k.PublicKey())
	}
	return bundle.Entry[bundle.Delegation]{Name: name, Value: bundle.Delegation{Keys: bundle.NewList(lines...), Quorum: 1, Expires: nowUnix + 86400,
		Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("cert"), Accounts: bundle.NewList("deploy")}}}
}

type refuser struct {
	r     *rig
	st    *state.Store
	bases *bundle.Bases
}

func (r *rig) refuser() refuser {
	r.t.Helper()
	st := r.store()
	doc, ok, err := st.Applied(r.t.Context())
	must(r.t, err)
	if !ok {
		r.t.Fatal("no document is applied")
	}
	g, _ := doc.Grants()
	return refuser{r, st, bundle.NewBases(g)}
}

func (f refuser) keep(kind bundle.Kind, rev bundle.Revocation, why error, by ...ssh.Signer) string {
	f.r.t.Helper()
	return f.signed(kind, f.r.record(kind, rev, by...), why, by...)
}

func (f refuser) signed(kind bundle.Kind, in verify.Signed, why error, by ...ssh.Signer) string {
	f.r.t.Helper()
	keys := make([]ssh.PublicKey, len(by))
	for i, k := range by {
		keys[i] = k.PublicKey()
	}
	fp, err := bundle.ReadFootprint(namespaceOf(kind), in.Raw)
	must(f.r.t, err)
	v := verify.RecordVerdict{Verdict: verify.Verdict{Outcome: verify.Refused, Reason: why}, Kept: true, Namespace: namespaceOf(kind), Signers: keys,
		Basis: f.bases.Of(fp)}
	must(f.r.t, f.st.KeepRecord(f.r.t.Context(), in, v))
	return bundle.RecordID(in.Raw)
}

func (r *rig) refused() []string {
	r.t.Helper()
	var out []string
	for st, err := range r.store().Records(r.t.Context()) {
		must(r.t, err)
		if st.Refused {
			out = append(out, st.ID)
		}
	}
	return out
}

func certOf(t *testing.T, ca ssh.Signer, serial uint64) ssh.PublicKey {
	t.Helper()
	cert := &ssh.Certificate{Key: signer(t, "certified").PublicKey(), Serial: serial, CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"}, ValidBefore: ssh.CertTimeInfinity}
	must(t, cert.SignCert(rand.Reader, ca))
	return cert
}

func onlySigner(st *bundle.Stored, k ssh.Signer) bool {
	return len(st.Signers) == 1 && line(st.Signers[0]) == line(k.PublicKey())
}

func (r *rig) kept(id string) *bundle.Stored {
	r.t.Helper()
	for st, err := range r.store().Records(r.t.Context()) {
		must(r.t, err)
		if st.ID == id {
			return &st
		}
	}
	return nil
}

func (r *rig) readmitting() bool {
	_, err := os.Stat(filepath.Join(r.stateDir, "readmit.json"))
	return err == nil
}
