package apply

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestAHostBelowTheFloorStillLandsTheRecordsOfItsInbox(t *testing.T) {
	for _, c := range []struct {
		name    string
		doc     func(docs) verify.Signed
		err     error
		applied func(docs) verify.Signed
	}{
		{"a record alone", nil, nil, first},
		{"a record beside a widening, which is refused", wider, generation.ErrNoKRLListing, first},
		{"a record beside a widening that also narrows, which is refused", mixed, generation.ErrNoKRLListing, first},
		{"a record beside a narrowing, which lands", narrower, nil, narrower},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			r.floor = generation.ErrNoKRLListing
			r.login = signer(t, "revoked").PublicKey()
			b := newInbox(t)
			b.put(wire.KindRevocation, r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(r.login)})}, r.admin))
			if c.doc != nil {
				b.put(wire.KindGrants, c.doc(d))
			}
			_, rep, err := r.walk(b)
			if h := r.held(); !errors.Is(err, c.err) || said(rep.Dangers, generation.ErrNoKRLListing.Error()) != (c.err != nil) ||
				rep.Ended != 1 || !r.listed(r.login) || h.applied != hash(c.applied(d)) || h.staged || len(b.left()) != 0 {
				t.Errorf("the run: %v, dangers %q, %d sessions ended, revoked listed %v, host %+v, inbox left %q; want %v, a danger that says the refusal "+
					"only for an error, the session ended, the record live, the document of the row applied and nothing staged",
					err, rep.Dangers, rep.Ended, r.listed(r.login), h, b.left(), c.err)
			}
		})
	}
}

func TestAHostBelowTheFloorStillRevertsAnArmedWidening(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(r *rig) error
	}{
		{"the deadline passes in a run of the timer", func(r *rig) error {
			r.clock = r.clock.Add(2 * time.Hour)
			_, err := r.pipeline().Run(r.t.Context(), Trigger{}, nil)
			return err
		}},
		{"the owner's revert verb", func(r *rig) error {
			_, err := r.oneShotWith(Trigger{Revert: true}, func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err })
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			_, _, err = r.apply(Options{ConfirmWithin: time.Hour}, d.wider)
			must(t, err)
			r.floor = generation.ErrNoKRLListing
			if err := c.run(r); err != nil {
				t.Fatal(err)
			}
			if h := r.held(); h.applied != hash(d.first) || h.record || h.staged || h.confirmed {
				t.Errorf("after the run: %+v; want the first document applied again and no change waiting", h)
			}
		})
	}
}
