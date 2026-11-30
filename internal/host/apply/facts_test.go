package apply

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestARunWhoseRootReachScanHangsStillRevertsAndRendersItsRecords(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
	must(t, err)
	revoked := signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
	r.clock = r.clock.Add(2 * time.Hour)
	r.scanHangs, r.scanTimeout = true, 50*time.Millisecond

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	rep, err := r.pipeline().Run(ctx, Trigger{}, nil)
	if h := r.held(); err != nil || h.applied != hash(d.first) || h.record || !slices.Equal(rep.Refused, []string{hash(d.wider)}) || !r.listed(revoked) {
		t.Errorf("run %v, host %+v, refused %v, revoked key listed %v; want the wider document reverted and the record in the live KRL",
			err, h, rep.Refused, r.listed(revoked))
	}
}

func TestARenderOfAScanThatWasCutShortIsRenderedAgainByTheNextRunThatFinishesIt(t *testing.T) {
	for _, c := range []struct {
		name string
		cut  func(r *rig, d docs)
	}{
		{"a record that Revoke renders", func(r *rig, d docs) {
			r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(signer(t, "revoked").PublicKey())})}, r.admin)
			_, err := r.pipeline().Run(t.Context(), Trigger{}, nil)
			must(t, err)
		}},
		{"a document that publish renders", func(r *rig, d docs) {
			_, _, err := r.apply(Options{}, d.narrower)
			must(t, err)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.scanHangs, r.scanTimeout = true, 20*time.Millisecond
			c.cut(r, d)
			cut, err := r.store().Unrendered(t.Context())
			must(t, err)
			waiting, err := r.store().KeptUnrendered(t.Context())
			must(t, err)
			cutLive, err := r.gens().Live()
			must(t, err)
			r.scanHangs = false
			_, err = r.pipeline().Run(t.Context(), Trigger{}, nil)
			must(t, err)
			rendered, err := r.store().Unrendered(t.Context())
			must(t, err)
			live, err := r.gens().Live()
			must(t, err)
			if !cut || waiting != 0 || rendered || live == cutLive {
				t.Errorf("marker after the cut scan %v counting %d waiting, after the next run %v, live generation renewed %v; want the marker counting "+
					"none, then no marker and a new render", cut, waiting, rendered, live != cutLive)
			}
		})
	}
}

func TestARunWhoseJournalHangsForManyConnectionsEndsTheRevokedSessionBehindThemWithinAsManyRunsAsConnections(t *testing.T) {
	const hung = 8
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	r.login = signer(t, "revoked").PublicKey()
	r.keep(bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin)
	r.hung, r.hang, r.enforceTimeout = hung, time.Minute, 50*time.Millisecond
	ended := 0
	for run := 1; run <= hung+1 && ended == 0; run++ {
		r.clock = r.clock.Add(time.Nanosecond)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		rep, err := r.pipeline().Run(ctx, Trigger{}, nil)
		callerEnded := ctx.Err() != nil
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || callerEnded {
			t.Fatalf("run %d: %v, the caller's end reached %v; want the loop's own deadline to cut it", run, err, callerEnded)
		}
		ended = rep.Ended
	}
	if ended != 1 {
		t.Errorf("the revoked session was not ended in %d runs over %d connections whose reads hang or wait behind a hung one; want it ended", hung+1, hung)
	}
}
