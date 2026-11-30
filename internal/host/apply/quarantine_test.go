package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAPrologueThatFailsStillLandsTheRecordsOfItsInbox(t *testing.T) {
	for _, c := range []struct {
		name     string
		damage   func(*rig)
		landed   bool
		inboxErr bool
	}{
		{"a prologue that fails every run", nil, true, false},
		{"a prologue that fails beside a record store that cannot be read", func(r *rig) {
			must(r.t, os.WriteFile(filepath.Join(r.stateDir, "records", "notes.txt"), []byte("x"), 0o600))
		}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			must(t, r.pipeline().guard.Confirm(t.Context()))
			r.keep(bundle.Revocation{TS: 9, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "held").PublicKey())})}, r.admin)
			_, _, err = r.apply(Options{})
			if !errors.Is(err, state.ErrDamaged) {
				t.Fatalf("the run before: %v; want the prologue's damage", err)
			}
			if c.damage != nil {
				c.damage(r)
			}
			r.login = signer(t, "revoked").PublicKey()
			b := newInbox(t)
			b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin))
			b.put(wire.KindGrants, d.wider2)
			_, rep, err := r.walk(b)
			drained := len(b.left()) == 0
			if !errors.Is(err, state.ErrDamaged) || r.listed(r.login) != c.landed || (rep.Ended == 1) != c.landed || drained != c.landed ||
				r.appliedHash() != hash(d.wider) || said(rep.Dangers, "leaves its inbox") != c.inboxErr || said(rep.Dangers, "ends no revoked session") != c.inboxErr {
				t.Errorf("the run: %v, revoked listed %v, %d sessions ended, inbox left %q, applied %s, dangers %q; want the prologue's damage, "+
					"the record landed %v, the grants document waiting and the line that the run leaves its inbox and ends no session %v",
					err, r.listed(r.login), rep.Ended, b.left(), r.appliedHash(), rep.Dangers, c.landed, c.inboxErr)
			}
		})
	}
}

func TestAQuarantinedRecordHoldsOffNoRecordAndNothingThatItRevokedComesBack(t *testing.T) {
	retire := func(r *rig, id string) []wireIn {
		return []wireIn{{wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 3, Retire: bundle.NewList(id)}, r.admin)}}
	}
	for _, c := range []struct {
		name   string
		set    func(r *rig)
		arrive func(r *rig, quarantined string) []wireIn
		revert bool
		landed bool
		ended  bool
		err    error
	}{
		{"a record that arrives while it is quarantined", nil, arrival, false, true, true, nil},
		{"a run with nothing to render", nil, nil, false, false, false, nil},
		{"a retire of it", nil, retire, false, false, false, nil},
		{"a record that arrives while the live generation has no revoked set", (*rig).stripRevokedSet, arrival, false, false, true, bundle.ErrUnloadable},
		{"the owner's revert while the live generation has no revoked set", (*rig).stripRevokedSet, nil, true, false, false, bundle.ErrUnloadable},
		{"a record that arrives while the live revoked set is cut short at the end of a line", (*rig).cutRevokedSet, arrival, false, false, true, bundle.ErrUnloadable},
		{"a record that arrives while the live revoked set is not the file whose digest the manifest holds", (*rig).misdigestRevokedSet,
			arrival, false, false, true, bundle.ErrUnloadable},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			gone := signer(t, "quarantined").PublicKey()
			id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(gone)})}, r.admin)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			live, err := r.gens().Live()
			must(t, err)
			path := filepath.Join(r.stateDir, "records", id+".json")
			must(t, os.WriteFile(path, []byte("{"), 0o600))
			if c.set != nil {
				c.set(r)
			}
			r.login = arrived(t)
			var rep Report
			var ins []wireIn
			if c.revert {
				rep, err = r.oneShotWith(Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err })
			} else {
				b := newInbox(t)
				if c.arrive != nil {
					ins = c.arrive(r, id)
				}
				for _, in := range ins {
					b.put(in.kind, in.obj)
				}
				_, rep, err = r.walk(b)
			}
			for _, in := range ins {
				if _, err := os.Stat(r.store().RecordPath(bundle.RecordID(in.obj.Raw))); err != nil {
					t.Errorf("the host does not keep the record that the inbox delivered: %v", err)
				}
			}
			if (rep.Ended == 1) != c.ended {
				t.Errorf("%d sessions ended; want the session of the key that the arriving record revokes ended %v", rep.Ended, c.ended)
			}
			now := filepath.Base(r.liveDir())
			_, armed := os.Stat(filepath.Join(r.stateDir, revert.RecordName))
			if !errors.Is(err, c.err) || (c.err == nil) != (err == nil) || !r.listed(gone) || r.listed(arrived(t)) != c.landed ||
				(c.set != nil && (now != live || armed != nil || r.appliedHash() != hash(d.wider))) {
				t.Errorf("the run: %v, the quarantined record's key listed %v, the new record's %v, live %s after %s, armed %v, applied %s; want %v, "+
					"the quarantined record's key listed, the new one's %v, and with no revoked set the live generation and the change kept",
					err, r.listed(gone), r.listed(arrived(t)), now, live, armed == nil, r.appliedHash(), c.err, c.landed)
			}
			if !said(rep.Dangers, id) || !said(rep.Dangers, path) || said(rep.Dangers, "revoked set cannot be read") != (c.set != nil) {
				t.Errorf("dangers %q; want a line that names %s and %s, and one for the revoked set %v", rep.Dangers, id, path, c.set != nil)
			}
		})
	}
}

func TestARenderPastTheBoundWhileARecordIsQuarantinedWaitsAndDefersItsGrantsDocument(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	gone := signer(t, "quarantined").PublicKey()
	id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(gone)})}, r.admin)
	_, _, err = r.walk(newInbox(t))
	must(t, err)
	r.padRevokedSet(bundle.MaxRevoked)
	live := filepath.Base(r.liveDir())
	must(t, os.WriteFile(r.store().RecordPath(id), []byte("{"), 0o600))
	waiting := signer(t, "waiting").PublicKey()
	r.keep(bundle.Revocation{TS: 3, Add: bundle.NewList(bundle.Target{Key: line(waiting)})}, r.admin)

	r.login = arrived(t)
	b := newInbox(t)
	for _, in := range arrival(r, id) {
		b.put(in.kind, in.obj)
	}
	b.put(wire.KindGrants, d.narrower)
	_, rep, err := r.walk(b)
	must(t, err)
	if r.appliedHash() != hash(d.first) || filepath.Base(r.liveDir()) != live || r.listed(arrived(t)) || r.listed(waiting) || !r.listed(gone) {
		t.Errorf("applied %s, live %s after %s, the arrived key listed %v, the waiting key %v, the quarantined key %v; want the first document "+
			"applied, the live generation kept, and only the quarantined key listed", r.appliedHash(), filepath.Base(r.liveDir()), live,
			r.listed(arrived(t)), r.listed(waiting), r.listed(gone))
	}
	if g, rec := rep.Pulled.Grants, rep.Pulled.Records; g[verify.Deferred] != 1 || rec[verify.Accepted] != 1 || rec[hostspool.Failed] != 0 {
		t.Errorf("grants %v, records %v; want the grants document deferred and the record accepted", g, rec)
	}
	if !said(rep.Dangers, fmt.Sprintf("would pass the %d things", bundle.MaxRevoked)) || !said(rep.Dangers, "2 records that the host kept") ||
		!said(rep.Dangers, "(1 in this run)") || !said(rep.Dangers, "a copy of the quarantined record that parses replaces the stored one") ||
		!said(rep.Dangers, "root removes the stored copy") || !said(rep.Dangers, "enough carried things that have a not_after pass it") {
		t.Errorf("dangers %q; want the line of the full set that counts the 2 waiting records and the 1 deferred document and gives the 3 ways the wait ends", rep.Dangers)
	}
}

func TestARevertWhileItsRenderWouldPassTheBoundWaitsAndOnlyTheOwnersRevertFails(t *testing.T) {
	for _, c := range []struct {
		name    string
		trigger Trigger
		body    func(context.Context, *Pipeline) error
		err     error
	}{
		{"a revert that is due", Trigger{}, nil, nil},
		{"the owner's revert", Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err }, bundle.ErrRevokedFull},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			id := r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "quarantined").PublicKey())})}, r.admin)
			_, _, err = r.walk(newInbox(t))
			must(t, err)
			r.padRevokedSet(bundle.MaxRevoked)
			must(t, os.WriteFile(r.store().RecordPath(id), []byte("{"), 0o600))
			r.keep(bundle.Revocation{TS: 3, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "waiting").PublicKey())})}, r.admin)
			r.clock = r.clock.Add(2 * time.Hour)

			var rep Report
			if c.body == nil {
				rep, err = r.pipeline().Run(t.Context(), c.trigger, nil)
			} else {
				rep, err = r.oneShotWith(c.trigger, c.body)
			}
			if h := r.held(); !errors.Is(err, c.err) || (c.err == nil) != (err == nil) || h.applied != hash(d.wider) || !h.record ||
				len(rep.Refused) != 0 || said(rep.Dangers, "its prologue failed") || !said(rep.Dangers, fmt.Sprintf("would pass the %d things", bundle.MaxRevoked)) {
				t.Errorf("run %v, host %+v, refused %q, dangers %q; want %v, the wider document applied with its change waiting, nothing refused, "+
					"and the full set's line and no failed prologue", err, h, rep.Refused, rep.Dangers, c.err)
			}
		})
	}
}

func TestTheAcceptedRecordsOfARunFailUnlessARevokeMadeThemLiveOrTheLastOneWaits(t *testing.T) {
	for _, row := range []struct {
		name    string
		revokes []landing
		failed  bool
	}{
		{"the first revoke made them live", []landing{{live: true}, {}}, false},
		{"the last revoke waits for a full set", []landing{{}, {waits: true}}, false},
		{"the first revoke waits and the last fails for another reason", []landing{{waits: true}, {}}, true},
	} {
		p := &Pipeline{}
		p.report.Pulled.Records = hostspool.Tally{verify.Accepted: 1}
		p.recordsLive(row.revokes...)
		if got := p.report.Pulled.Records[hostspool.Failed] == 1; got != row.failed {
			t.Errorf("%s: records %v; want the accepted record failed: %v", row.name, p.report.Pulled.Records, row.failed)
		}
	}
}

func TestTheFullSetsLineSaysARenderWentLiveOnlyWhenOneDidAfterTheLastWait(t *testing.T) {
	full := fmt.Errorf("render: %w", bundle.ErrRevokedFull)
	r := newRig(t)
	r.enrol()
	for _, row := range []struct {
		name     string
		live     []bool
		rendered bool
	}{
		{"a render that waits and a later one that goes live", []bool{false, true}, true},
		{"a render that goes live between 2 that wait", []bool{false, true, false}, false},
	} {
		p := r.pipeline()
		for _, live := range row.live {
			if live {
				p.full.ended()
			} else {
				p.waitsWhileFull(full)
			}
		}
		if got := p.fullLine(t.Context(), full); strings.Contains(got, "though a later render of the run went live") != row.rendered ||
			strings.Contains(got, "renders nothing new") == row.rendered {
			t.Errorf("%s: the line is %q; want it to say that a later render went live: %v", row.name, got, row.rendered)
		}
	}
}

func (r *rig) padRevokedSet(n int) { r.padRevokedSetWith(n, paddingKey) }

func paddingKey(i int) bundle.ThingLine {
	fp, secret := sha256.Sum256(fmt.Appendf(nil, "padding key %d", i)), sha256.Sum256(fmt.Appendf(nil, "padding secret %d", i))
	return bundle.ThingLine{Key: hex.EncodeToString(fp[:]), Secret: hex.EncodeToString(secret[:])}
}

// padRevokedSetWith adds the things that at gives to the live generation's revoked set until it holds n things, and
// gives its manifest the file's digest. at must give things that differ from each other and from every thing that a
// record or a document names.
func (r *rig) padRevokedSetWith(n int, at func(i int) bundle.ThingLine) {
	r.t.Helper()
	path := filepath.Join(r.liveDir(), render.RevokedFile)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a test fixture
	must(r.t, err)
	var pad bytes.Buffer
	held := bytes.Count(raw, []byte("\n")) - 1
	must(r.t, render.WriteRevoked(&pad, func(yield func(bundle.Thing) bool) {
		for i := held; i < n; i++ {
			th, err := bundle.ThingOf(at(i))
			must(r.t, err)
			if !yield(th) {
				return
			}
		}
	}))
	_, things, _ := bytes.Cut(pad.Bytes(), []byte("\n"))
	raw = append(raw, things...)
	must(r.t, os.WriteFile(path, raw, 0o600)) //nolint:gosec // G703: a test fixture
	sum := sha256.Sum256(raw)
	r.setRevokedDigest(hex.EncodeToString(sum[:]))
}

type wireIn struct {
	kind wire.Kind
	obj  verify.Signed
}

func arrival(r *rig, _ string) []wireIn {
	return []wireIn{{wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 2, Add: bundle.NewList(bundle.Target{Key: line(arrived(r.t))})}, r.admin)}}
}

func arrived(t testing.TB) ssh.PublicKey { return signer(t, "arrived").PublicKey() }

func (r *rig) stripRevokedSet() {
	r.t.Helper()
	r.editManifest(func(files map[string]json.RawMessage) { delete(files, render.RevokedFile) })
	must(r.t, os.Remove(filepath.Join(r.liveDir(), render.RevokedFile)))
}

func (r *rig) cutRevokedSet() {
	r.t.Helper()
	path := filepath.Join(r.liveDir(), render.RevokedFile)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a test fixture
	must(r.t, err)
	if len(raw) == 0 {
		r.t.Fatal("the live revoked set is empty, so there is no line to cut")
	}
	must(r.t, os.WriteFile(path, raw[:bytes.LastIndexByte(raw[:len(raw)-1], '\n')+1], 0o600)) //nolint:gosec // G703: a test fixture
}

func (r *rig) misdigestRevokedSet() {
	r.t.Helper()
	r.setRevokedDigest(strings.Repeat("0", 64))
}

func (r *rig) setRevokedDigest(digest string) {
	r.t.Helper()
	r.editManifest(func(files map[string]json.RawMessage) {
		var e map[string]any
		must(r.t, json.Unmarshal(files[render.RevokedFile], &e))
		e["sha256"] = digest
		raw, err := json.Marshal(e)
		must(r.t, err)
		files[render.RevokedFile] = raw
	})
}

func (r *rig) liveDir() string {
	r.t.Helper()
	live, err := filepath.EvalSymlinks(filepath.Join(r.storeDir, "current"))
	must(r.t, err)
	return live
}

func (r *rig) editManifest(edit func(files map[string]json.RawMessage)) {
	r.t.Helper()
	manifest := filepath.Join(r.liveDir(), "manifest.json")
	raw, err := os.ReadFile(manifest) //nolint:gosec // G304: a test fixture
	must(r.t, err)
	m, files := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	must(r.t, json.Unmarshal(raw, &m))
	must(r.t, json.Unmarshal(m["files"], &files))
	edit(files)
	if m["files"], err = json.Marshal(files); err != nil {
		r.t.Fatal(err)
	}
	raw, err = json.Marshal(m)
	must(r.t, err)
	must(r.t, os.WriteFile(manifest, raw, 0o644)) //nolint:gosec // G306: the manifest's mode
}
