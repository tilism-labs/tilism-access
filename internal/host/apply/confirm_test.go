package apply

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
)

func TestAnOwnersConfirmNeedsTheProbesPassBeforeItsDeadline(t *testing.T) {
	none := func(*rig) {}
	for _, c := range []struct {
		name          string
		before, after func(r *rig)
		late          bool
		want          error
	}{
		{"a confirm while sshd's reload waits is refused", func(r *rig) { r.reload = errSshd }, none, false, ErrUnprobed},
		{"a confirm that the login probe refuses is refused", none, func(r *rig) { r.probe = loginprobe.ErrRefused }, false, ErrUnprobed},
		{"a confirm whose deadline passes during its run is refused", none, none, true, ErrConfirmLate},
		{"a confirm whose deadline passes during its probe is refused", none, func(r *rig) {
			r.onProbe = func() { r.clock = r.clock.Add(2 * time.Hour) }
		}, false, ErrConfirmLate},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			c.before(r)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			c.after(r)
			_, err = r.oneShot(func(ctx context.Context, p *Pipeline) error {
				if c.late {
					r.clock = r.clock.Add(2 * time.Hour)
				}
				_, err := p.Confirm(ctx)
				return err
			})
			if h := r.held(); !errors.Is(err, c.want) || (!h.record && h.applied != hash(d.first)) {
				t.Errorf("Confirm: %v, host %+v; want %v and the window not confirmed", err, h, c.want)
			}
		})
	}
}
