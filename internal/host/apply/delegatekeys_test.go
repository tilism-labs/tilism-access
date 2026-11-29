package apply

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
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

// delegatingTo delegates certificates to each of keys, 1 delegation per key named by its place, so that a document that
// adds a key keeps every delegation of the one before it whole and Apply can arm it.
func delegatingTo(t *testing.T, keys ...string) func(*bundle.Grants) {
	return func(g *bundle.Grants) {
		es := make([]bundle.Entry[bundle.Delegation], len(keys))
		for i, key := range keys {
			es[i] = bundle.Entry[bundle.Delegation]{Name: fmt.Sprintf("ci%d", i), Value: bundle.Delegation{Keys: bundle.NewList(key), Quorum: 1,
				Expires: nowUnix + 86400, Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: bundle.NewList("cert")}}}
		}
		ents, err := bundle.NewEntries(es...)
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
		second       []int
		window       bool
		whileWaiting []int
		trigger      Trigger
		then         func(context.Context, *Pipeline) error
		want         []int
	}{
		{"a new document that names another key", 3, []int{1}, false, nil, Trigger{}, nil, []int{1, 2}},
		{"a change that waits, and its confirm, which keeps the keys of both documents", 2, []int{0, 1}, true, []int{0, 1}, Trigger{}, confirm, []int{0, 1}},
		{"a change that waits, and its revert", 3, []int{0, 1}, true, []int{0, 1, 2}, Trigger{Revert: true}, revert, []int{0, 2}},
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
			named := make([]string, len(c.second))
			for i, k := range c.second {
				named[i] = keys.Keys[k].Pub
			}
			_, rep, err := r.apply(o, r.doc(2, hash(first), delegatingTo(t, named...), "ops", "dev"))
			must(t, err)
			if h := r.held(); h.record != c.window {
				t.Fatalf("a change waits: %v, want %v", h.record, c.window)
			}
			before := []int{0, 1, 2}[:c.keys]
			if c.window {
				r.keysAre(keys, "while the change waits:", c.whileWaiting)
				before = c.whileWaiting
			}
			if c.then != nil {
				rep, err = r.oneShotWith(c.trigger, c.then)
				must(t, err)
			}
			r.keysAre(keys, "at the end:", c.want)
			var want []string
			for _, i := range before {
				if !slices.Contains(c.want, i) {
					want = append(want, delegatekey.Fingerprint(keys.Keys[i].Pub))
				}
			}
			const destroyed = "the run destroyed "
			switch line := destroyed + "1 delegate keys that no document names, by fingerprint: " + strings.Join(want, ", "); {
			case len(want) == 0 && slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.HasPrefix(d, destroyed) }):
				t.Errorf("the run's dangers are %q, want no line of destroyed keys", rep.Dangers)
			case len(want) > 0 && !slices.Contains(rep.Dangers, line):
				t.Errorf("the run's dangers are %q, want the line %q", rep.Dangers, line)
			}
		})
	}
}

func TestAPruneThatFailsToWriteSaysWhichKeysItMayHaveDestroyed(t *testing.T) {
	r := newRig(t)
	r.enrol()
	keys := madeKeys(t, 2)
	first := r.doc(1, "", delegatingTo(t, keys.Keys[0].Pub), "ops")
	_, _, err := r.apply(Options{}, first)
	must(t, err)
	must(t, r.store().SetDelegateKeys(t.Context(), keys))
	r.writeFail = func(path string) error {
		if filepath.Base(path) == "delegate-keys.json" {
			return errFailed
		}
		return nil
	}
	_, rep, err := r.apply(Options{}, r.doc(2, hash(first), delegatingTo(t, keys.Keys[1].Pub), "ops", "dev"))
	must(t, err)
	want := "the prune of 1 delegate keys that no document names failed while it wrote the keys that remain, so these may be destroyed already, by fingerprint: " +
		delegatekey.Fingerprint(keys.Keys[0].Pub)
	if !slices.ContainsFunc(rep.Dangers, func(d string) bool { return strings.HasPrefix(d, want) }) {
		t.Errorf("the run's dangers are %q, want a line that starts %q", rep.Dangers, want)
	}
}
