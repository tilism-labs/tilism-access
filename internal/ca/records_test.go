package ca

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const readKey, otherReadKey = 7, 8

func recordDoc(read int) policydoc.Doc {
	d := headDoc()
	d.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: keyLine(read), Device: "laptop"})
	return d
}

func revocation(role string, add ...bundle.Target) bundle.Revocation {
	return bundle.Revocation{Tenant: tenant, Role: role, Scope: "tenant", TS: 1, Add: bundle.NewList(add...)}
}

func entryOf(t *testing.T, rev bundle.Revocation, by ...int) *commonv1.Entry {
	t.Helper()
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatal(err)
	}
	ns := map[string]string{"owner": bundle.NamespaceRevokeOwner, "agent": bundle.NamespaceRevokeAgent}[rev.Role]
	e := &commonv1.Entry{Object: raw}
	for _, n := range by {
		sig, err := sshsig.Sign(signerN(n), ns, raw)
		if err != nil {
			t.Fatal(err)
		}
		e.Sigs = append(e.Sigs, sig)
	}
	return e
}

func nextHead(read int) policydoc.Doc {
	d := recordDoc(read)
	d.Version, d.Previous = 2, "sha256:"+strings.Repeat("0", 64)
	return d
}

type pagedRecords struct{ entries []*commonv1.Entry }

func (p *pagedRecords) GetRecords(_ context.Context, after string) ([]*commonv1.Entry, error) {
	var next *commonv1.Entry
	nextID := ""
	for _, e := range p.entries {
		if id := bundle.RecordID(e.GetObject()); id > after && (next == nil || id < nextID) {
			next, nextID = e, id
		}
	}
	if next == nil {
		return nil, nil
	}
	return []*commonv1.Entry{next}, nil
}

type round struct {
	doc     policydoc.Doc
	entries []*commonv1.Entry
}

func refresh(t *testing.T, r *Records, pages *pagedRecords, p round, now time.Time) Pass {
	t.Helper()
	pages.entries = p.entries
	got, err := r.read(t.Context(), p.doc, now)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return got
}

func revokedAt(t *testing.T, r *Records, d policydoc.Doc, ask agentdoc.Ask, now time.Time) bool {
	t.Helper()
	got, err := r.Revoked(t.Context(), d, ask, now)
	if err != nil {
		t.Fatalf("Revoked: %v", err)
	}
	return got
}

func TestJudgeRefusesARevokedAgentUntilAnOwnerRetireReachesThePass(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	byID := entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), ID: "agent-m"}), readKey)
	id := bundle.RecordID(byID.GetObject())
	clear := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: 2, Clear: bundle.NewList(bundle.Ref{Record: id})}
	retire := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: 3, Retire: bundle.NewList(id)}
	pages := &pagedRecords{}
	records := NewRecords(pages, v, quiet)
	j, err := New(Config{
		Tenant: tenant, Key: signerN(caKey), RelayKey: signerN(relayKey).PublicKey(), Verifier: v,
		Heads: fixedHeads{head: mustHead(t, v, d), ok: true}, Revocations: records, Spends: openSpends(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name    string
		entries []*commonv1.Entry
		at      time.Time
		want    Outcome
	}{
		{"a read key's record of the agent's ID", []*commonv1.Entry{byID}, epoch, Refused},
		{"that record and the owner's clear of it, which ends nothing", []*commonv1.Entry{byID, entryOf(t, clear, adminKey)}, epoch.Add(31 * time.Second), Refused},
		{"that record and the owner's retire of it", []*commonv1.Entry{byID, entryOf(t, retire, adminKey)}, epoch.Add(62 * time.Second), Issued},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages.entries = row.entries
			r, err := j.Judge(t.Context(), mustJob(t, baseAsk(), agentM, "agent-m"), row.at)
			if err != nil || r.Outcome != row.want || row.want == Refused && r.Refusal != ownerv1.Refusal_REFUSAL_REVOKED {
				t.Fatalf("Judge = %v %v, %v; want %v", r.Outcome, r.Refusal, err, row.want)
			}
		})
	}
}

func TestRefreshIgnoresARecordThatTheHeadDoesNotAdmit(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	moved := nextHead(otherReadKey)
	target := bundle.Target{CA: keyLine(caKey), ID: "agent-m"}
	byID := entryOf(t, revocation("agent", target), readKey)
	byBoth := entryOf(t, revocation("agent", target), readKey, otherReadKey)
	otherSig, err := sshsig.Sign(signerN(readKey), bundle.NamespaceRevokeAgent, []byte("other bytes"))
	if err != nil {
		t.Fatal(err)
	}
	badSig := &commonv1.Entry{Object: byID.GetObject(), Sigs: [][]byte{otherSig}}
	junk := []byte("not a record")
	junkSig, err := sshsig.Sign(signerN(readKey), bundle.NamespaceRevokeAgent, junk)
	if err != nil {
		t.Fatal(err)
	}
	unparsed := &commonv1.Entry{Object: junk, Sigs: [][]byte{junkSig}}
	principal := entryOf(t, revocation("agent", bundle.Target{CA: keyLine(caKey), Principal: "deploy@s1"}), readKey)
	for _, row := range []struct {
		name    string
		before  *round
		now     round
		revoked bool
		ignored int
		why     IgnoreReason
	}{
		{"a record that a read key of the head signed", nil, round{d, []*commonv1.Entry{byID}}, true, 0, 0},
		{"a record whose signer left the head", &round{d, []*commonv1.Entry{byID}}, round{moved, []*commonv1.Entry{byID}}, false, 1, IgnoredUnsigned},
		{"a record whose signature became a bad one", &round{d, []*commonv1.Entry{byID}}, round{d, []*commonv1.Entry{badSig}}, false, 1, IgnoredUnsigned},
		{"a record that the role rules refuse", nil, round{d, []*commonv1.Entry{principal}}, false, 1, IgnoredNotAdmitted},
		{"a record whose signed bytes do not parse", nil, round{d, []*commonv1.Entry{unparsed}}, false, 1, IgnoredUnparsed},
		{"a record that a key new to the head also signed", &round{d, []*commonv1.Entry{byBoth}}, round{moved, []*commonv1.Entry{byBoth}}, true, 0, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages := &pagedRecords{}
			r := NewRecords(pages, v, quiet)
			if row.before != nil {
				refresh(t, r, pages, *row.before, epoch)
			}
			got := refresh(t, r, pages, row.now, epoch)
			if revoked := revokedAt(t, r, row.now.doc, baseAsk(), epoch); revoked != row.revoked || got.Ignored != row.ignored || got.IgnoredBy[row.why] != row.ignored {
				t.Errorf("Revoked = %v with %d ignored, %v by reason; want %v with %d, all %s", revoked, got.Ignored, got.IgnoredBy, row.revoked, row.ignored, row.why)
			}
		})
	}
}

func TestRevokedAsksAboutTheCertificateThatCheck7Builds(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	envelope := baseAsk()
	envelope.Agent, envelope.Account, envelope.Command = "agent-n", "root", "/usr/bin/id"
	for _, row := range []struct {
		name  string
		entry *commonv1.Entry
		ask   agentdoc.Ask
	}{
		{"a key entry on the agent's key", entryOf(t, revocation("agent", bundle.Target{Key: keyLine(agentM)}), readKey), baseAsk()},
		{"a principal entry on the ask's account and host", entryOf(t, revocation("owner", bundle.Target{CA: keyLine(caKey), Principal: "deploy@s1"}), adminKey), baseAsk()},
		{"a line entry on the ask's command", entryOf(t, revocation("owner", bundle.Target{CA: keyLine(caKey), Principal: "root@s1", Command: "/usr/bin/id"}), adminKey), envelope},
	} {
		t.Run(row.name, func(t *testing.T) {
			pages := &pagedRecords{}
			r := NewRecords(pages, v, quiet)
			refresh(t, r, pages, round{d, []*commonv1.Entry{row.entry}}, epoch)
			if !revokedAt(t, r, d, row.ask, epoch) {
				t.Error("Revoked = false; want true")
			}
		})
	}
}

func TestRevokedReadsExpiryAtTheMark(t *testing.T) {
	v := newVerifier(t)
	d := recordDoc(readKey)
	serial, err := certshape.Serial(askID)
	if err != nil {
		t.Fatal(err)
	}
	entry := entryOf(t, revocation("owner", bundle.Target{CA: keyLine(caKey), Serial: serial, NotAfter: epoch.Unix()}), adminKey)
	late := epoch.Add(8 * 24 * time.Hour)
	type step struct{ ts, now time.Time }
	for _, row := range []struct {
		name  string
		steps []step
		want  bool
	}{
		{"an ask on time 8 days after the entry", []step{{late, late}}, false},
		{"a clock 8 days ahead of the ask", []step{{epoch, late}}, true},
		{"an ask whose ts is 8 days ahead of the clock", []step{{late, epoch}}, true},
		{"a clock that steps back after a late ask", []step{{late, late}, {epoch, epoch}}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := NewRecords(&pagedRecords{[]*commonv1.Entry{entry}}, v, quiet)
			var got bool
			for _, s := range row.steps {
				ask := baseAsk()
				ask.TS = uint64(s.ts.Unix()) //nolint:gosec // a fixed positive time
				got = revokedAt(t, r, d, ask, s.now)
			}
			if got != row.want {
				t.Errorf("Revoked = %v; want %v", got, row.want)
			}
		})
	}
}
