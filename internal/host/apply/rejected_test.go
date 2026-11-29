package apply

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type undone struct {
	rep     Report
	docs    []verify.Signed
	version uint64
}

func (r *rig) armed(within time.Duration) docs {
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(r.t, err)
	_, _, err = r.apply(Options{ConfirmWithin: within}, d.wider)
	must(r.t, err)
	return d
}

func TestEveryRevertAndWithdrawNamesTheDocumentItUndidWithItsVersion(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(t *testing.T, r *rig) undone
	}{
		{"a probe refusal after the swap", func(t *testing.T, r *rig) undone {
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.probe = loginprobe.ErrRefused
			_, rep, err := r.apply(Options{}, d.wider)
			must(t, err)
			return undone{rep, []verify.Signed{d.wider}, 2}
		}},
		{"the probe's bound passed with the reload failing", func(t *testing.T, r *rig) undone {
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.reload = errSshd
			_, _, err = r.apply(Options{}, d.wider)
			must(t, err)
			r.clock = r.clock.Add(probeBound)
			_, rep, err := r.apply(Options{})
			must(t, err)
			return undone{rep, []verify.Signed{d.wider}, 2}
		}},
		{"the dead-man's deadline", func(t *testing.T, r *rig) undone {
			d := r.armed(time.Hour)
			r.clock = r.clock.Add(2 * time.Hour)
			_, rep, err := r.apply(Options{})
			must(t, err)
			return undone{rep, []verify.Signed{d.wider}, 2}
		}},
		{"the watchdog's run", func(t *testing.T, r *rig) undone {
			d := r.armed(time.Hour)
			rec, _, err := r.pipeline().guard.Read(t.Context())
			must(t, err)
			_, rep, err := r.runWith(Trigger{RevertID: rec.ID}, Options{})
			must(t, err)
			return undone{rep, []verify.Signed{d.wider}, 2}
		}},
		{"the owner's revert", func(t *testing.T, r *rig) undone {
			d := r.armed(time.Hour)
			rep, err := r.oneShotWith(Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err })
			must(t, err)
			return undone{rep, []verify.Signed{d.wider}, 2}
		}},
		{"a window of 2 documents", func(t *testing.T, r *rig) undone {
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider, d.wider2)
			must(t, err)
			r.clock = r.clock.Add(2 * time.Hour)
			_, rep, err := r.apply(Options{})
			must(t, err)
			return undone{rep, []verify.Signed{d.wider, d.wider2}, 3}
		}},
		{"a first document that the probe refuses", func(t *testing.T, r *rig) undone {
			r.enrol()
			d := r.docs()
			r.probe = loginprobe.ErrRefused
			_, rep, err := r.apply(Options{}, d.first)
			must(t, err)
			return undone{rep, []verify.Signed{d.first}, 1}
		}},
		{"a withdraw that the next run finishes after a crash at its listing", func(t *testing.T, r *rig) undone {
			r.enrol()
			d := r.docs()
			r.probe, r.crash = loginprobe.ErrRefused, "listed"
			if _, _, err := r.apply(Options{}, d.first); !errors.As(err, &errKilled{}) {
				t.Fatalf("the first run: %v; want it killed at the listing", err)
			}
			r.crash = ""
			_, rep, err := r.apply(Options{})
			must(t, err)
			return undone{rep, []verify.Signed{d.first}, 1}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			got := c.do(t, r)
			newest := got.docs[len(got.docs)-1]
			if j := got.rep.Rejected; j == nil || j.Hash != hash(newest) || j.Version != got.version {
				t.Errorf("Rejected %+v; want %s at version %d", j, hash(newest), got.version)
			}
			if kept, version, ok, err := r.store().KeptRejected(t.Context()); err != nil || !ok || kept != hash(newest) || version != got.version {
				t.Errorf("kept %s at %d, %v, %v; want %s at %d", kept, version, ok, err, hash(newest), got.version)
			}
			if len(got.docs) < 2 {
				return
			}
			applied := r.appliedHash()
			for _, d := range got.docs {
				out, _, err := r.apply(Options{}, d)
				if err != nil || out.Verdict.Outcome != verify.Stale || r.appliedHash() != applied || !slices.Contains(r.held().replaced, hash(d)) {
					t.Errorf("a resend of %s: %v, %v, applied %s; want it listed and stale, with %s still applied", hash(d), out.Verdict.Outcome, err, r.appliedHash(), applied)
				}
			}
		})
	}
}

func TestARevertFinishedAfterLandNamesTheDocumentWithTheVersionItKept(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	rec, _, err := r.pipeline().guard.Read(t.Context())
	must(t, err)
	r.crash = "after-swap"
	if _, err := r.oneShot(func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err }); !errors.As(err, &errKilled{}) {
		t.Fatalf("the revert: %v; want it killed after its swap", err)
	}
	r.crash = ""
	st := r.store()
	unlock, err := st.Lock(t.Context())
	must(t, err)
	must(t, st.Land(t.Context(), rec.Confirmed, rec.Unconfirmed))
	must(t, unlock())
	_, rep, err := r.apply(Options{})
	must(t, err)
	if j := rep.Rejected; j == nil || j.Hash != hash(d.wider) || j.Version != 2 {
		t.Errorf("Rejected %+v; want %s at version 2", j, hash(d.wider))
	}
	if kept, version, _, err := r.store().KeptRejected(t.Context()); err != nil || kept != hash(d.wider) || version != 2 {
		t.Errorf("kept %s at %d, %v; want %s at 2, as the first run kept it", kept, version, err, hash(d.wider))
	}
}

func TestARevertWhoseNewestDocumentIsUnknownClearsTheRejectionAnEarlierRevertKept(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	r.clock = r.clock.Add(2 * time.Hour)
	_, _, err := r.apply(Options{})
	must(t, err)
	if kept, _, ok, err := r.store().KeptRejected(t.Context()); err != nil || !ok || kept != hash(d.wider) {
		t.Fatalf("the first revert kept %s, %v, %v; want %s", kept, ok, err, hash(d.wider))
	}
	window := r.doc(2, hash(d.first), nil, "ops", "dev", "qa", "ci")
	_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, window)
	must(t, err)
	unknown := bundle.RecordID([]byte("a document that never went live"))
	p := r.pipeline()
	_, err = p.guard.Arm(t.Context(), p.boot(), time.Hour, hash(window), unknown)
	must(t, err)
	r.clock = r.clock.Add(2 * time.Hour)
	_, rep, err := r.apply(Options{})
	must(t, err)
	if r.appliedHash() != hash(d.first) {
		t.Fatalf("applied %s; want the second revert landed on %s", r.appliedHash(), hash(d.first))
	}
	if kept, version, ok, err := r.store().KeptRejected(t.Context()); err != nil || ok {
		t.Errorf("kept %s at %d, %v, %v; want none after a revert that did not undo it", kept, version, ok, err)
	}
	if j := rep.Rejected; j == nil || j.Hash != unknown || j.Version != 0 {
		t.Errorf("Rejected %+v; want %s at the unknown version 0", j, unknown)
	}
}

func TestARevertWhoseRejectionCannotBeKeptStillLandsAndNamesTheDocument(t *testing.T) {
	r := newRig(t)
	d := r.armed(time.Hour)
	r.clock = r.clock.Add(2 * time.Hour)
	marks := 0
	r.writeFail = func(path string) error {
		if filepath.Base(path) == "mark.json" {
			if marks++; marks > 1 {
				return errFailed
			}
		}
		return nil
	}
	_, rep, err := r.apply(Options{})
	if err != nil || r.appliedHash() != hash(d.first) {
		t.Fatalf("the run: %v, applied %s; want the revert landed", err, r.appliedHash())
	}
	if j := rep.Rejected; j == nil || j.Hash != hash(d.wider) || j.Version != 2 {
		t.Errorf("Rejected %+v; want %s at version 2", j, hash(d.wider))
	}
	if !slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, hash(d.wider)) && strings.Contains(l, "not kept") }) {
		t.Errorf("dangers %q; want a line that names %s as not kept", rep.Dangers, hash(d.wider))
	}
}
