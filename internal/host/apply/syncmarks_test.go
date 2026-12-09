package apply

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestAVerifiedProofRecordsItsOwnTSInTheSyncMarks(t *testing.T) {
	for _, c := range []struct {
		name       string
		firstApply int64
		proofs     []uint64
		want       uint64
		wantFirst  uint64
	}{
		{"the proof's own ts, though the run's mark is later", 0, []uint64{nowUnix - 300}, nowUnix - 300, 0},
		{"a later proof with a later ts moves it", 0, []uint64{nowUnix - 300, nowUnix - 200}, nowUnix - 200, 0},
		{"a later proof with an earlier ts leaves it", 0, []uint64{nowUnix - 200, nowUnix - 300}, nowUnix - 200, 0},
		{"a proof below first_sync_apply lowers it to that ts", 3600, []uint64{nowUnix - 300}, nowUnix - 300, nowUnix - 300},
		{"a proof above first_sync_apply leaves it", -600, []uint64{nowUnix - 300}, nowUnix - 300, nowUnix - 600},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			if c.firstApply != 0 {
				must(t, r.store().SetFirstSyncApply(t.Context(), time.Unix(nowUnix+c.firstApply, 0)))
			}
			p := r.pipeline()
			p.mark = time.Unix(nowUnix, 0)
			for _, ts := range c.proofs {
				must(t, inboxSink{p: p}.Sync(t.Context(), bundle.SyncProof{TS: ts}, nil))
			}
			if got, ok, err := r.store().LastVerifiedSync(t.Context()); err != nil || !ok || got != c.want {
				t.Errorf("last_verified_sync = %d, %v, %v; want %d", got, ok, err, c.want)
			}
			if got, err := r.store().FirstSyncApply(t.Context()); err != nil || got != c.wantFirst {
				t.Errorf("first_sync_apply = %d, %v; want %d", got, err, c.wantFirst)
			}
		})
	}
}

func TestASyncProofsTsIsHeldToTheHostsClockWhenTheTimeMarkIs30MinutesBehindIt(t *testing.T) {
	for _, c := range []struct {
		name string
		ts   uint64
		want error
	}{
		{"a proof at the host's clock is a sync", nowUnix, nil},
		{"a proof at the time mark is not a sync", nowUnix - 30*60, verify.ErrNotSync},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			sync := p384Signer("sync")
			in := r.doc(1, "", func(g *bundle.Grants) { g.SyncKeys = bundle.NewList(line(sync.PublicKey())) }, "ops")
			_, _, err := r.apply(Options{}, in)
			must(t, err)
			p := r.pipeline()
			p.mark = time.Unix(nowUnix-30*60, 0)
			nonce := strings.Repeat("a", 64)
			expect, err := inboxSink{p: p, want: verify.Expect{Aud: "a1", Host: server, Nonces: []string{nonce}}}.Expect(t.Context())
			must(t, err)
			_, raw, err := bundle.NewSyncProofDraft(bundle.SyncProof{Aud: "a1", HeadHash: hash(in), HeadVersion: 1, Host: server,
				Nonce: nonce, Records: expect.Records, TS: c.ts})
			must(t, err)
			sig, err := sshsig.Sign(sync, bundle.NamespaceSync, raw)
			must(t, err)
			if _, err := verify.New(r.verifier, p.cfg.Store, p.cfg.Generations).SyncProof(t.Context(), raw, sig, expect); !errors.Is(err, c.want) {
				t.Errorf("SyncProof = %v; want %v", err, c.want)
			}
		})
	}
}

func TestFirstSyncApplyIsTheClockOfTheFirstDocumentThatSetsSyncHours(t *testing.T) {
	r := newRig(t)
	r.enrol()
	withHours := func(hours uint64) func(*bundle.Grants) {
		return func(g *bundle.Grants) {
			g.SyncKeys = bundle.NewList(line(p384Signer("sync").PublicKey()))
			g.RoutineSyncHours = hours
		}
	}
	previous := ""
	for i, c := range []struct {
		name  string
		hours uint64
		at    int64
		want  uint64
	}{
		{"a document with no hours leaves the field 0", 0, 0, 0},
		{"the first document with hours sets it to the clock", 24, 30, nowUnix + 30},
		{"a later document with hours leaves it", 48, 90, nowUnix + 30},
	} {
		r.clock = time.Unix(nowUnix+c.at, 0)
		in := r.doc(uint64(i+1), previous, withHours(c.hours), "ops")
		_, _, err := r.apply(Options{}, in)
		must(t, err)
		previous = hash(in)
		if got, err := r.store().FirstSyncApply(t.Context()); err != nil || got != c.want {
			t.Fatalf("%s: first_sync_apply = %d, %v; want %d", c.name, got, err, c.want)
		}
	}
}
