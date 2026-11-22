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

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestACrashAtEveryPointConvergesOnTheNextRun(t *testing.T) {
	const (
		applied   = "applied"
		reverted  = "reverted"
		withdrawn = "withdrawn"
	)
	refused := loginprobe.ErrRefused
	for _, c := range []struct {
		kind, point string
		probe, next error
		want        string
		fail        bool
	}{
		{"widening", "staged", nil, nil, applied, false}, {"widening", "confirmed-kept", nil, nil, applied, false},
		{"widening", "armed", nil, nil, applied, false}, {"widening", "file-written", nil, nil, applied, false},
		{"widening", "before-rename", nil, nil, applied, false}, {"widening", "after-rename", nil, nil, applied, false},
		{"widening", "marked", nil, nil, applied, false}, {"widening", "record-staged", nil, nil, applied, false},
		{"widening", "after-swap", nil, nil, applied, false}, {"widening", "published", nil, nil, applied, false},
		{"widening", "published", nil, nil, applied, true}, {"revert", "after-swap", refused, nil, reverted, false},
		{"widening", "recorded", nil, nil, applied, false}, {"widening", "recorded", nil, refused, reverted, false},
		{"widening", "probed", nil, nil, applied, false}, {"widening", "probed", nil, nil, applied, true},
		{"widening", "confirm-copied", nil, nil, applied, false}, {"widening", "record-dropped", nil, nil, applied, false},
		{"narrowing", "before-rename", nil, nil, applied, false}, {"narrowing", "after-swap", nil, nil, applied, false},
		{"first", "before-rename", nil, nil, applied, false}, {"first", "after-swap", nil, nil, applied, false},
		{"first", "published", nil, nil, applied, false}, {"first", "linked", nil, nil, applied, false},
		{"first", "recorded", nil, nil, applied, false},
		{"first", "published", nil, refused, withdrawn, false}, {"first", "listed", refused, nil, withdrawn, false},
		{"first", "unlinked", refused, nil, withdrawn, false},
	} {
		name := c.kind + " at " + c.point
		if c.probe != nil || c.next != nil {
			name += " that the probe refuses"
		}
		if c.fail {
			name = c.kind + " that the probe passes and whose run fails at " + c.point
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			doc, keys := d.wider, `principals="ops@s1,dev@s1,qa@s1"`
			if c.kind == "narrowing" {
				doc, keys = d.narrower, `principals="ops@s1"`
			}
			if c.kind == "first" {
				doc, keys = d.first, `principals="ops@s1,dev@s1"`
			} else {
				_, _, err := r.apply(Options{}, d.first)
				must(t, err)
			}
			r.crash, r.probe = c.point, c.probe
			switch {
			case c.fail:
				r.crash, r.fail = "", c.point
			case c.kind == "revert":
				r.crash, r.onProbe = "", func() { r.crash = c.point }
			}
			_, _, err := r.apply(Options{}, doc)
			if stopped := errors.As(err, new(errKilled)) || (c.fail && errors.Is(err, errFailed)); !stopped {
				t.Fatalf("the run did not stop at %s: %v", c.point, err)
			}
			r.crash, r.fail, r.probe, r.onProbe = "", "", c.next, nil
			_, rep, err := r.apply(Options{}, doc)
			must(t, err)
			h, want := r.held(), hash(doc)
			switch c.want {
			case reverted:
				want, keys = hash(d.first), `principals="ops@s1,dev@s1"`
				if !slices.Equal(rep.Refused, []string{hash(doc)}) || rep.Rejected == nil || !errors.Is(rep.Rejected.Why, ErrReverted) {
					t.Errorf("Refused %v, Rejected %+v; want the document refused as reverted", rep.Refused, rep.Rejected)
				}
			case withdrawn:
				want, keys = "", ""
			}
			if h.applied != want || h.staged || h.record || h.confirmed || !strings.Contains(h.keys, keys) ||
				slices.Contains(h.replaced, hash(doc)) != (c.want != applied) {
				t.Errorf("after the next run: %+v; want %q applied, live with %s, and nothing staged or waiting", h, want, keys)
			}
		})
	}
}

func TestAPrologueStepThatFailsIsDangerAndTheRunStillEndsRevokedSessions(t *testing.T) {
	const degraded = "prologue failed"
	scanErr, errReload := errors.New("the group file cannot be read"), errors.New("the unit is masked")
	for _, c := range []struct {
		name    string
		setup   func(*rig, docs)
		in      func(docs) verify.Signed
		applied func(docs) verify.Signed
		danger  string
		err     error
	}{
		{"the reload of a publish", func(r *rig, _ docs) { r.reload = errReload }, narrower, narrower, "reload", nil},
		{"the reload at the start of a run", func(r *rig, d docs) {
			r.reload = errReload
			_, _, err := r.apply(Options{}, d.narrower)
			must(r.t, err)
		}, nil, narrower, "reload", nil},
		{"settle", func(r *rig, _ docs) {
			must(r.t, os.WriteFile(filepath.Join(r.stateDir, "applying.json"), []byte("{"), 0o600))
		}, narrower, first, degraded, state.ErrDamaged},
		{"the confirm finish", func(r *rig, d docs) {
			_, _, err := r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(r.t, err)
			must(r.t, r.pipeline().guard.Confirm(r.t.Context()))
		}, wider2, wider, degraded, state.ErrDamaged},
		{"the probe of a change armed with no window", func(r *rig, d docs) {
			r.crash = "recorded"
			if _, _, err := r.apply(Options{}, d.wider); !errors.As(err, new(errKilled)) {
				r.t.Fatalf("the run was not killed: %v", err)
			}
			r.crash, r.fail = "", "confirm-copied"
		}, wider2, wider, degraded, errFailed},
		{"the revert", func(r *rig, d docs) {
			_, _, err := r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(r.t, err)
			r.clock, r.scanErr = r.clock.Add(2*time.Hour), scanErr
		}, wider2, wider, degraded, scanErr},
		{"Heal", func(r *rig, _ docs) {
			must(r.t, os.WriteFile(filepath.Join(r.storeDir, "current", "keys", "evil"), []byte("x\n"), 0o644)) //nolint:gosec // G306: damage
			r.scanErr = scanErr
		}, narrower, first, degraded, scanErr},
		{"the reload after Heal's swap", func(r *rig, _ docs) {
			must(r.t, os.WriteFile(filepath.Join(r.storeDir, "current", "keys", "evil"), []byte("x\n"), 0o644)) //nolint:gosec // G306: damage
			r.reload = errReload
		}, narrower, narrower, "reload", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			c.setup(r, d)
			var in []verify.Signed
			if c.in != nil {
				in = append(in, c.in(d))
			}
			r.login = signer(t, "revoked").PublicKey()
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin)
			_, rep, err := r.apply(Options{}, in...)
			said := slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, c.danger) })
			if !errors.Is(err, c.err) || rep.Ended != 1 || !said || r.appliedHash() != hash(c.applied(d)) {
				t.Errorf("run %v, ended %d, dangers %q, applied %s; want %v, the session ended, a line that says %q and %s applied",
					err, rep.Ended, rep.Dangers, r.appliedHash(), c.err, c.danger, hash(c.applied(d)))
			}
		})
	}
}

func TestAPublishWhoseSwapFailsIsJudgedByWhatTheLiveLinkSays(t *testing.T) {
	for _, c := range []struct {
		name           string
		unreadable     bool
		docs           []func(docs) verify.Signed
		applied        func(docs) verify.Signed
		staged, record bool
	}{
		{"a link that cannot be read", true, []func(docs) verify.Signed{wider}, first, true, true},
		{"a link that cannot be read, and a second document of the run", true, []func(docs) verify.Signed{narrower, wider}, first, true, false},
		{"a link that names the new generation", false, []func(docs) verify.Signed{wider}, wider, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			gen := filepath.Join(r.storeDir, "gen")
			r.fail = "after-swap"
			if c.unreadable {
				r.onFail = func() { must(t, os.Chmod(gen, 0o777)) } //nolint:gosec // G302: a store that someone other than root could change, so its link cannot be read
			}
			var outs []Outcome
			var errs []error
			p := r.pipeline()
			_, _ = p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
				for _, doc := range c.docs {
					out, err := p.Apply(ctx, doc(d), Options{})
					outs, errs = append(outs, out), append(errs, err)
					must(t, os.Chmod(gen, 0o755)) //nolint:gosec // G302: the mode of the store's generations
					r.fail, r.onFail = "", nil
				}
				return nil
			})
			if h := r.held(); errors.Is(errs[0], generation.ErrSwapUnknown) != c.unreadable || h.applied != hash(c.applied(d)) || h.staged != c.staged || h.record != c.record {
				t.Fatalf("after the failed swap: %v, host %+v; want the swap unknown %v, %s applied, staged %v and armed %v",
					errs[0], h, c.unreadable, hash(c.applied(d)), c.staged, c.record)
			}
			if len(outs) == 2 && (outs[1].Verdict.Outcome != verify.Deferred || errs[1] != nil) {
				t.Errorf("the second document: %+v, %v; want it deferred", outs[1], errs[1])
			}
			_, _, err = r.apply(Options{})
			must(t, err)
			if h := r.held(); h.applied != hash(c.docs[0](d)) || h.staged || h.record {
				t.Errorf("after the next run: %+v; want %s applied and confirmed", h, hash(c.docs[0](d)))
			}
		})
	}
}

// A widening that the probe refuses is made due before it is reverted, so a revert that fails is retried by the next
// run and the widening never stays live until the owner's deadline.
func TestARefusedWideningWhoseRevertFailsIsRevertedByTheNextRun(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	r.probe = loginprobe.ErrRefused
	r.onProbe = func() { r.scanErr = errors.New("the group file cannot be read") }
	if _, _, err := r.apply(Options{ConfirmWithin: time.Hour}, d.wider); err == nil {
		t.Fatal("the revert did not fail")
	}
	r.probe, r.onProbe, r.scanErr = nil, nil, nil
	_, rep, err := r.apply(Options{})
	must(t, err)
	if h := r.held(); h.applied != hash(d.first) || h.record || !slices.Equal(rep.Refused, []string{hash(d.wider)}) {
		t.Errorf("after the next run: %+v, refused %v; want the widening reverted", h, rep.Refused)
	}
}

func TestAnOwnerRevertCutAfterItsSwapIsFinishedByTheNextRun(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
	must(t, err)
	rec, _, err := r.pipeline().guard.Read(t.Context())
	must(t, err)
	r.crash = "after-swap"
	if _, _, err := r.runWith(Trigger{RevertID: rec.ID}, Options{}); !errors.As(err, &errKilled{}) {
		t.Fatalf("the owner's revert: %v; want it killed after its swap", err)
	}
	r.crash = ""
	revoked := signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
	_, rep, err := r.apply(Options{})
	if h := r.held(); err != nil || h.applied != hash(d.first) || h.record || !slices.Equal(rep.Refused, []string{hash(d.wider)}) || !r.listed(revoked) {
		t.Errorf("the next run: %v, host %+v, refused %v, revoked listed %v; want the revert finished and the record live", err, h, rep.Refused, r.listed(revoked))
	}
}

func TestAFailedArmLeavesNoConfirmedDocumentForALaterApplyOfTheRun(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	r.timer = errors.New("no bus")
	p := r.pipeline()
	_, err = p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
		if _, err := p.Apply(ctx, d.wider, Options{ConfirmWithin: time.Hour}); err == nil {
			return errors.New("the arm did not fail")
		}
		_, err := p.Apply(ctx, d.narrower, Options{})
		return err
	})
	if h := r.held(); err != nil || h.applied != hash(d.narrower) || h.confirmed || h.staged {
		t.Errorf("run %v, host %+v; want the narrower document applied and no confirmed.json", err, h)
	}
}
