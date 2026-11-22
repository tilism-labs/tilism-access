package apply

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

var errSshd = errors.New("sshd does not answer")

func TestAnOwnersRevertCutShortIsFinishedByTheNextRun(t *testing.T) {
	for _, c := range []struct {
		name, crash string
		within      time.Duration
		land        bool
	}{
		{"a crash before the swap", "marked", 0, false},
		{"a crash after the swap", "after-swap", 0, false},
		{"a crash after Land", "after-swap", 0, true},
		{"a crash before the swap of a revert of the owner's window", "marked", time.Hour, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			if c.within == 0 {
				r.reload = errSshd
			}
			_, _, err = r.apply(Options{ConfirmWithin: c.within}, d.wider)
			must(t, err)
			rec, _, err := r.pipeline().guard.Read(t.Context())
			must(t, err)
			r.crash = c.crash
			if _, err := r.oneShot(func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err }); !errors.As(err, &errKilled{}) {
				t.Fatalf("the revert: %v; want it killed at %s", err, c.crash)
			}
			r.crash, r.reload = "", nil
			if c.land {
				st := r.store()
				unlock, err := st.Lock(t.Context())
				must(t, err)
				must(t, st.Land(t.Context(), rec.Confirmed, rec.Unconfirmed))
				must(t, unlock())
			}
			if _, _, err := r.apply(Options{}); err != nil {
				t.Fatalf("the run after the cut revert: %v", err)
			}
			if h := r.held(); h.applied != hash(d.first) || h.record || h.confirmed || !slices.Contains(h.replaced, hash(d.wider)) {
				t.Errorf("host %+v; want the revert finished: the first document applied and %s refused", h, hash(d.wider))
			}
		})
	}
}
