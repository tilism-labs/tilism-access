package apply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func (r *rig) window(t *testing.T) docs {
	t.Helper()
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider, d.wider2)
	must(t, err)
	return d
}

func (r *rig) oneShot(call func(context.Context, *Pipeline) error) (rep Report, err error) {
	r.t.Helper()
	return r.oneShotWith(Trigger{}, call)
}

func (r *rig) oneShotWith(t Trigger, call func(context.Context, *Pipeline) error) (rep Report, err error) {
	r.t.Helper()
	p := r.pipeline()
	defer func() {
		switch v := recover().(type) {
		case nil:
		case killed:
			err = errKilled(v)
		default:
			panic(v)
		}
	}()
	return p.Run(r.t.Context(), t, func(ctx context.Context) error { return call(ctx, p) })
}

func TestAnOwnersConfirmAcceptsAndListsEveryDocumentOfItsWindow(t *testing.T) {
	for _, c := range []struct {
		name, crash string
		damagedKeys bool
	}{
		{"the confirm lists every document of the window", "", false},
		{"a confirm cut after its copy is finished by the next run", "confirm-copied", false},
		{"a confirm answers when delegate-keys.json is damaged, and the report says the keys are not pruned", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			d := r.window(t)
			r.crash = c.crash
			if c.damagedKeys {
				must(t, os.WriteFile(filepath.Join(r.stateDir, "delegate-keys.json"), []byte("not a key set"), 0o600))
			}
			var got Confirmation
			rep, err := r.oneShot(func(ctx context.Context, p *Pipeline) (err error) {
				got, err = p.Confirm(ctx)
				return err
			})
			r.crash = ""
			said := slices.ContainsFunc(rep.Dangers, func(line string) bool {
				return strings.Contains(line, "delegate keys that no document names are not pruned")
			})
			if said != c.damagedKeys {
				t.Errorf("the report holds the dangers %q; want the prune's danger line exactly when the key file is damaged (%v)", rep.Dangers, c.damagedKeys)
			}
			if c.crash != "" && !errors.As(err, &errKilled{}) {
				t.Fatalf("the confirm: %v; want it killed at %s", err, c.crash)
			}
			if c.crash == "" {
				want := Confirmation{Documents: []string{hash(d.wider), hash(d.wider2)}, Applied: hash(d.wider2)}
				if err != nil || !slices.Equal(got.Documents, want.Documents) || got.Applied != want.Applied {
					t.Errorf("Confirm = %+v, %v; want %+v", got, err, want)
				}
			} else if _, _, err := r.apply(Options{}); err != nil {
				t.Fatalf("the run after the cut confirm: %v", err)
			}
			if h := r.held(); h.applied != hash(d.wider2) || h.record || h.confirmed {
				t.Errorf("host %+v; want the window's last document confirmed, with no record and no confirmed.json", h)
			}
		})
	}
}

func TestConfirmAndRevertLeaveAHostWithNoOwnersChangeAsItIs(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *rig, d docs)
		call  func(context.Context, *Pipeline) error
		want  error
	}{
		{"a confirm with no change waiting confirms nothing", func(*rig, docs) {}, func(ctx context.Context, p *Pipeline) error {
			got, err := p.Confirm(ctx)
			if err == nil && (got.Documents != nil || got.Applied != "") {
				return errors.New("the confirm accepted something")
			}
			return err
		}, nil},
		{"a revert with no change waiting reverts nothing", func(*rig, docs) {}, func(ctx context.Context, p *Pipeline) error {
			got, err := p.Revert(ctx)
			if err == nil && len(got) > 0 {
				return errors.New("the revert undid something")
			}
			return err
		}, nil},
		{"a confirm of a change that waits for the probe is refused", func(r *rig, d docs) {
			r.reload = errors.New("sshd does not answer")
			_, _, err := r.apply(Options{}, d.wider)
			must(r.t, err)
		}, func(ctx context.Context, p *Pipeline) error { _, err := p.Confirm(ctx); return err }, ErrProbeOwns},
		{"a one-shot on a rolled-back host is refused", func(r *rig, _ docs) { must(r.t, r.store().RollBack(r.t.Context())) },
			func(ctx context.Context, p *Pipeline) error { _, err := p.Confirm(ctx); return err }, ErrRolledBack},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			c.setup(r, d)
			before := r.held()
			if _, err := r.oneShot(c.call); !errors.Is(err, c.want) {
				t.Errorf("the one-shot: %v; want %v", err, c.want)
			}
			if after := r.held(); after.applied != before.applied || after.record != before.record || !slices.Equal(after.replaced, before.replaced) {
				t.Errorf("host %+v after the one-shot, %+v before; want it as it was", after, before)
			}
		})
	}
}

func TestAnOwnersRevertUndoesEveryDocumentOfItsChange(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(r *rig) (docs, []string)
	}{
		{"a window of 2 documents", func(r *rig) (docs, []string) {
			d := r.window(r.t)
			return d, []string{hash(d.wider), hash(d.wider2)}
		}},
		{"a change armed with no window whose reload lands in the revert's run", func(r *rig) (docs, []string) {
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(r.t, err)
			r.reload = errSshd
			_, _, err = r.apply(Options{}, d.wider)
			must(r.t, err)
			r.reload = nil
			return d, []string{hash(d.wider)}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			d, want := c.change(r)
			rep, err := r.oneShotWith(Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err })
			h, last := r.held(), len(want)-1
			if err != nil || !slices.Equal(rep.Refused, want) || h.applied != hash(d.first) || h.record || !slices.Contains(h.replaced, want[last]) {
				t.Errorf("the revert's run: %v, refused %v, host %+v; want %v undone and %s applied", err, rep.Refused, h, want, hash(d.first))
			}
			if j := rep.Rejected; j == nil || j.Hash != want[last] || !strings.Contains(j.Why.Error(), strings.Join(want[:last], " ")) {
				t.Errorf("Rejected %+v; want %s, with %v in its reason", j, want[last], want[:last])
			}
		})
	}
}

func TestAnOwnersRevertMarksTheRecordThatTheSettleLeft(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
	must(t, err)
	window, _, err := r.pipeline().guard.Read(t.Context())
	must(t, err)
	r.clock = r.clock.Add(10 * time.Minute)
	r.crash = "armed"
	if _, _, err := r.apply(Options{ConfirmWithin: time.Hour}, d.wider2); !errors.As(err, &errKilled{}) {
		t.Fatalf("the second widening: %v; want it killed after its arm", err)
	}
	r.crash = "after-swap"
	if _, err := r.oneShotWith(Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err }); !errors.As(err, &errKilled{}) {
		t.Fatalf("the revert's run: %v; want it killed after its swap", err)
	}
	r.crash = ""
	rec, held, err := r.pipeline().guard.Read(t.Context())
	if err != nil || !held || rec.ID != window.ID || !rec.Reverting || !slices.Equal(rec.Unconfirmed, window.Unconfirmed) {
		t.Errorf("the record after the cut revert: %+v, held %v, %v; want the window's %s, marked as reverting, over %v", rec, held, err, window.ID, window.Unconfirmed)
	}
}

func TestARolledBackHostWithdrawsItsDropInAndAppliesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		roll func(r *rig) error
	}{
		{"a rollback withdraws the drop-in", func(r *rig) error {
			_, err := r.pipeline().Run(r.t.Context(), Trigger{RollBack: true}, nil)
			return err
		}},
		{"a run after a rollback cut at its mark withdraws the drop-in", func(r *rig) error {
			if err := r.store().RollBack(r.t.Context()); err != nil {
				return err
			}
			_, err := r.pipeline().Run(r.t.Context(), Trigger{}, nil)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			if err := c.roll(r); err != nil || r.linked() {
				t.Fatalf("the rollback: %v, drop-in linked %v; want it withdrawn", err, r.linked())
			}
			b := newInbox(t)
			b.put(wire.KindGrants, d.wider)
			r.reload = errors.New("sshd does not answer")
			if _, _, err := r.walk(b); err != nil || r.appliedHash() != hash(d.first) || r.linked() || len(b.left()) > 0 {
				t.Errorf("a later run: %v, applied %s, linked %v, inbox %v; want nothing applied and the inbox drained", err,
					r.appliedHash(), r.linked(), b.left())
			}
		})
	}
}
