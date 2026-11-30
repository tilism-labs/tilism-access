package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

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
	r.editManifest(func(files map[string]json.RawMessage) {
		var e map[string]any
		must(r.t, json.Unmarshal(files[render.RevokedFile], &e))
		e["sha256"] = strings.Repeat("0", 64)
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
