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

	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestADocumentThatSshdHasNotReadIsJudgedOnlyOnceItHas(t *testing.T) {
	reload := func(r *rig, block bool) {
		r.reload = nil
		if block {
			r.reload = errors.New("the unit is masked")
		}
	}
	foreign := func(r *rig, block bool) {
		if block {
			must(r.t, os.WriteFile(r.dropIn(), []byte("X11Forwarding no\n"), 0o644)) //nolint:gosec // G306: sshd's drop-in
			return
		}
		must(r.t, os.Remove(r.dropIn()))
	}
	for _, c := range []struct {
		name   string
		fresh  bool
		block  func(*rig, bool)
		next   error
		second bool
	}{
		{"a first document whose reload fails", true, reload, nil, false},
		{"a first document whose reload fails and that the probe refuses once sshd reads it", true, reload, loginprobe.ErrRefused, false},
		{"a widening whose reload fails", false, reload, nil, false},
		{"a first document whose drop-in path holds another file", true, foreign, nil, false},
		{"a first document whose reload fails, and a second first document while it is unprobed", true, reload, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			doc, waiting := d.first, ""
			if !c.fresh {
				_, _, err := r.apply(Options{}, d.first)
				must(t, err)
				doc, waiting = d.wider, hash(d.wider)
			}
			docs := []verify.Signed{doc}
			if c.second {
				docs = append(docs, r.doc(1, "", nil, "qa"))
			}
			c.block(r, true)
			for run := range 2 {
				out, _, err := r.apply(Options{}, docs...)
				h := r.held()
				if err != nil || h.applied != waiting || h.staged != c.fresh || h.record == c.fresh || slices.Contains(h.replaced, hash(doc)) {
					t.Fatalf("run %d that sshd does not read: %v, host %+v; want no error, %q applied, and the document waiting and not listed", run+1, err, h, waiting)
				}
				if c.second && !errors.Is(out.Verdict.Reason, ErrProbeWaits) {
					t.Fatalf("run %d: the second first document %+v; want it deferred with ErrProbeWaits", run+1, out)
				}
			}
			c.block(r, false)
			r.probe = c.next
			_, _, err := r.apply(Options{}, doc)
			want, listed := hash(doc), false
			if c.next != nil {
				want, listed = "", true
			}
			if h := r.held(); err != nil || h.applied != want || h.staged || h.record || h.confirmed || slices.Contains(h.replaced, hash(doc)) != listed ||
				r.linked() == listed {
				t.Errorf("the run that sshd reads: %v, host %+v, linked %v; want %q applied, nothing waiting, and the document listed %v", err, h, r.linked(), want, listed)
			}
		})
	}
}

func TestNoDocumentLandsWhileAChangeWaitsForItsProbe(t *testing.T) {
	for _, c := range []struct {
		name  string
		later bool
		fail  string
	}{
		{"a narrowing in the run that publishes the widening", false, ""},
		{"a narrowing in a later run whose reload still fails", true, ""},
		{"a narrowing in the run whose confirm of the widening fails", false, "probed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			narrower := r.doc(3, hash(d.wider), nil, "ops")
			if r.fail = c.fail; c.fail == "" {
				r.reload = errors.New("the unit is masked")
			}
			docs := []verify.Signed{d.wider, narrower}
			if c.later {
				_, _, err := r.apply(Options{}, d.wider)
				must(t, err)
				docs = docs[1:]
			}
			var last Outcome
			p := r.pipeline()
			_, err = p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
				var errs []error
				for _, doc := range docs {
					var aerr error
					last, aerr = p.Apply(ctx, doc, Options{})
					errs = append(errs, aerr)
				}
				return errors.Join(errs...)
			})
			switch {
			case c.fail == "" && err != nil, c.fail != "" && !errors.Is(err, errFailed):
				t.Fatalf("the run of the narrowing: %v; want an error only from the failed confirm", err)
			case last.Verdict.Outcome != verify.Deferred || !errors.Is(last.Verdict.Reason, ErrProbeWaits) || last.Applied:
				t.Fatalf("the narrowing behind the waiting widening: %+v; want it deferred with ErrProbeWaits", last)
			}
			if h := r.held(); h.applied != hash(d.wider) || !h.record || slices.Contains(h.replaced, hash(d.wider)) || slices.Contains(h.replaced, hash(narrower)) {
				t.Fatalf("while the widening waits: %+v; want it applied and armed, and neither document listed", h)
			}
			r.reload, r.fail = nil, ""
			_, _, err = r.apply(Options{}, narrower)
			h := r.held()
			if err != nil || h.applied != hash(narrower) || h.staged || h.record || h.confirmed || slices.Contains(h.replaced, hash(d.wider)) ||
				!strings.Contains(h.keys, `principals="ops@s1"`) || strings.Contains(h.keys, "qa@s1") {
				t.Errorf("the run that sshd reads: %v, host %+v; want the narrowing applied and live, nothing waiting, and the widening confirmed", err, h)
			}
		})
	}
}

func TestAWideningThatHealRendersAgainWhileItsProbeWaitsIsProbed(t *testing.T) {
	for _, c := range []struct {
		name string
		file string
	}{
		{"a file added to keys/", filepath.Join("keys", "evil")},
		{"a manifest that cannot be decoded", "manifest.json"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.reload = errors.New("the unit is masked")
			_, _, err = r.apply(Options{}, d.wider)
			must(t, err)
			file := filepath.Join(r.storeDir, "current", c.file)
			if _, err := os.Stat(file); err == nil {
				must(t, os.Chmod(file, 0o644)) //nolint:gosec // G302: so that the damage can overwrite it
			}
			must(t, os.WriteFile(file, []byte("x\n"), 0o644)) //nolint:gosec // G306: damage
			_, rep, _ := r.apply(Options{})
			if live, err := r.gens().Live(); err != nil || !strings.HasPrefix(live, "heal-") || len(rep.Refused) != 0 {
				t.Fatalf("live %q, %v, refused %v; want Heal's generation and nothing refused", live, err, rep.Refused)
			}
			r.reload = nil
			_, rep, err = r.apply(Options{})
			if h := r.held(); err != nil || h.applied != hash(d.wider) || h.record || h.confirmed || len(rep.Refused) != 0 || slices.Contains(h.replaced, hash(d.wider)) {
				t.Errorf("the run that sshd reads: %v, host %+v, refused %v; want the widening probed and confirmed", err, h, rep.Refused)
			}
		})
	}
}

func TestAChangeThatWaitsForItsProbeHoldsNoRevocationAndEndsAtItsBound(t *testing.T) {
	for _, c := range []struct {
		name       string
		wall, boot time.Duration
		reverted   bool
	}{
		{"a revocation record while the widening waits", 0, 0, false},
		{"a run at the bound", probeBound, probeBound, true},
		{"a wall clock set back while the boot clock passed the bound", -299 * time.Second, probeBound + time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.reload = errors.New("the unit is masked")
			_, _, err = r.apply(Options{}, d.wider)
			must(t, err)
			revoked := signer(t, "revoked").PublicKey()
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
			narrower := r.doc(3, hash(d.wider), nil, "ops")
			r.shift(c.wall, c.boot)
			p := r.pipeline()
			rep, err := p.Run(t.Context(), Trigger{}, func(ctx context.Context) error {
				_, aerr := p.Apply(ctx, narrower, Options{})
				return errors.Join(aerr, p.Revoke(ctx))
			})
			h := r.held()
			if c.reverted {
				if err != nil || h.applied != hash(d.first) || h.record || !slices.Equal(rep.Refused, []string{hash(d.wider)}) || !slices.Contains(h.replaced, hash(d.wider)) ||
					strings.Contains(h.keys, "qa@s1") || !r.listed(revoked) {
					t.Errorf("the run at the bound: %v, host %+v, refused %v, revoked listed %v; want the widening reverted as refused and the revocation live", err, h, rep.Refused, r.listed(revoked))
				}
				return
			}
			want := "grants documents of the inbox wait for the login probe (1 in this run)"
			named := slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, want) && strings.Contains(l, hash(d.wider)) })
			if err != nil || h.applied != hash(d.wider) || !h.record || !r.listed(revoked) || !named {
				t.Fatalf("the run while the widening waits: %v, host %+v, revoked listed %v, dangers %q; want the widening waiting, named and counted, and the revocation live",
					err, h, r.listed(revoked), rep.Dangers)
			}
			r.reload = nil
			_, _, err = r.apply(Options{}, narrower)
			if h := r.held(); err != nil || h.applied != hash(narrower) || h.record || slices.Contains(h.replaced, hash(d.wider)) || !r.listed(revoked) {
				t.Errorf("the run that sshd reads: %v, host %+v, revoked listed %v; want the widening confirmed, the narrowing applied and the revocation live", err, h, r.listed(revoked))
			}
		})
	}
}
