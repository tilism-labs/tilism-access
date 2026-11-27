package apply

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func madeKeys(t *testing.T, n int) delegatekey.Set {
	t.Helper()
	chip := tpmtest.New()
	var s delegatekey.Set
	for range n {
		var err error
		s, _, _, err = delegatekey.Ensure(t.Context(), chip, delegatekey.Set{Keys: s.Keys}, time.Unix(nowUnix, 0))
		must(t, err)
	}
	return s
}

func delegatingTo(t *testing.T, key string) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		d := bundle.Delegation{Keys: bundle.NewList(key), Quorum: 1, Expires: nowUnix + 86400,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("cert")}}
		ents, err := bundle.NewEntries(bundle.Entry[bundle.Delegation]{Name: "ci", Value: d})
		must(t, err)
		g.Delegations = ents
	}
}

func (r *rig) keysAre(set delegatekey.Set, when string, idx []int) {
	r.t.Helper()
	got, _, err := r.store().DelegateKeys(r.t.Context())
	must(r.t, err)
	var held []int
	for _, k := range got.Keys {
		held = append(held, slices.IndexFunc(set.Keys, func(m delegatekey.Kept) bool { return m.Pub == k.Pub }))
	}
	if !slices.Equal(held, idx) {
		r.t.Errorf("%s the host holds the keys at %v of the %d it made, want those at %v", when, held, len(set.Keys), idx)
	}
}

func TestTheRunThatEndsAChangeDropsTheDelegateKeysOnlyTheDocumentItLeftNamed(t *testing.T) {
	confirm := func(ctx context.Context, p *Pipeline) error { _, err := p.Confirm(ctx); return err }
	revert := func(ctx context.Context, p *Pipeline) error { _, err := p.Revert(ctx); return err }
	for _, c := range []struct {
		name         string
		keys         int
		window       bool
		whileWaiting []int
		trigger      Trigger
		then         func(context.Context, *Pipeline) error
		want         []int
	}{
		{"a new document that names another key", 3, false, nil, Trigger{}, nil, []int{1, 2}},
		{"a change that waits, and its confirm", 2, true, []int{0, 1}, Trigger{}, confirm, []int{1}},
		{"a change that waits, and its revert", 3, true, []int{0, 1, 2}, Trigger{Revert: true}, revert, []int{0, 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			keys := madeKeys(t, c.keys)
			first := r.doc(1, "", delegatingTo(t, keys.Keys[0].Pub), "ops")
			_, _, err := r.apply(Options{}, first)
			must(t, err)
			must(t, r.store().SetDelegateKeys(t.Context(), keys))
			o := Options{}
			if c.window {
				o.ConfirmWithin = time.Hour
			}
			_, _, err = r.apply(o, r.doc(2, hash(first), delegatingTo(t, keys.Keys[1].Pub), "ops", "dev"))
			must(t, err)
			if h := r.held(); h.record != c.window {
				t.Fatalf("a change waits: %v, want %v", h.record, c.window)
			}
			if c.window {
				r.keysAre(keys, "while the change waits:", c.whileWaiting)
			}
			if c.then != nil {
				_, err = r.oneShotWith(c.trigger, c.then)
				must(t, err)
			}
			r.keysAre(keys, "at the end:", c.want)
		})
	}
}
