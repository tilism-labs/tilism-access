package recovery

import (
	"errors"
	"slices"
	"strconv"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type feed struct {
	t      *testing.T
	p      people
	rec    *recorder
	anchor policydoc.Anchor
	last   policydoc.Doc
}

func newFeed(t *testing.T) *feed {
	t.Helper()
	p := newPeople(t)
	first := p.first()
	raw, err := policydoc.Encode(&first)
	if err != nil {
		t.Fatal(err)
	}
	anchor := policydoc.Anchor{Keys: []string{lineOf(p.phone.PublicKey()), lineOf(p.laptop.PublicKey())}, Threshold: 1, Version: 1, Hash: policydoc.Hash(raw)}
	f := &feed{t: t, p: p, rec: newRecorder(anchor, lineOf(p.phone.PublicKey())), anchor: anchor, last: first}
	f.save(0, first, p.phone)
	return f
}

func (f *feed) savedOf(doc policydoc.Doc, who ...ssh.Signer) policydoc.Saved {
	f.t.Helper()
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		f.t.Fatal(err)
	}
	var signers []string
	for _, s := range who {
		signers = append(signers, lineOf(s.PublicKey()))
	}
	return policydoc.Saved{Anchor: f.anchor, Version: doc.Version, Signed: policydoc.Signed{Doc: raw}, Signers: signers}
}

func (f *feed) save(held uint64, doc policydoc.Doc, who ...ssh.Signer) {
	f.t.Helper()
	if err := f.rec.Save(f.t.Context(), held, f.savedOf(doc, who...)); err != nil {
		f.t.Fatalf("Save version %d: %v", doc.Version, err)
	}
	f.last = doc
}

func (f *feed) successor() policydoc.Doc {
	f.t.Helper()
	raw, err := policydoc.Encode(&f.last)
	if err != nil {
		f.t.Fatal(err)
	}
	doc := f.last
	doc.Version++
	doc.Previous = policydoc.Hash(raw)
	return doc
}

func (f *feed) next(edit func(*policydoc.Doc), who ...ssh.Signer) {
	f.t.Helper()
	doc := f.successor()
	edit(&doc)
	f.save(f.last.Version, doc, who...)
}

func (f *feed) history() History { return f.rec.history(f.anchor, f.last) }

func TestAWalkPastTheCapOffersEveryKeyTheAnchorLacks(t *testing.T) {
	lost := lineOf(newPeople(t).laptop.PublicKey())
	t.Run("1 version past the cap", func(t *testing.T) {
		f := newFeed(t)
		for range MaxSteps {
			f.next(func(d *policydoc.Doc) { d.Expires++ }, f.p.phone)
		}
		f.next(func(d *policydoc.Doc) { addAgent(t, d, "z", f.p.botA) }, f.p.phone)
		h := f.history()
		if got := named(h.Tainted(lost)); !h.Cut || len(h.Steps) != MaxSteps || !slices.Equal(got, []string{"agent z"}) {
			t.Errorf("the history is cut: %v with %d steps and offers %v, want true, %d and the agent z", h.Cut, len(h.Steps), got, MaxSteps)
		}
	})
	t.Run("more keys than it keeps", func(t *testing.T) {
		f := newFeed(t)
		f.rec.addable = 40
		seed := uint32(1000)
		replaceAll := func(d *policydoc.Doc) {
			d.Agents = policydoc.Entries[policydoc.Agent]{}
			for i := range 20 {
				addAgent(t, d, "a"+strconv.Itoa(i), signer(t, seed))
				seed++
			}
		}
		for range 3 {
			f.next(replaceAll, f.p.phone)
		}
		h := f.history()
		if !h.Cut || len(h.Steps) != 2 || len(h.Tainted(lost)) != 20 {
			t.Errorf("the history is cut: %v with %d steps and %d keys offered, want true, 2 and 20", h.Cut, len(h.Steps), len(h.Tainted(lost)))
		}
	})
}

func TestAStepKeepsAtMostMaxWidensLinesAndCountsTheRest(t *testing.T) {
	f := newFeed(t)
	f.next(func(d *policydoc.Doc) {
		for i := range 100 {
			addAgent(t, d, "a"+strconv.Itoa(i), signer(t, uint32(2000+i)))
		}
	}, f.p.laptop)
	step := f.history().Steps[0]
	if len(step.Widens) != maxWidens || len(step.Widens)+step.MoreWidens < 100 {
		t.Errorf("the step keeps %d widening lines and counts %d more, want %d and the rest of the 100", len(step.Widens), step.MoreWidens, maxWidens)
	}
}

func TestARecorderSavesOnlyOverTheRecordItHolds(t *testing.T) {
	tests := []struct {
		name    string
		held    uint64
		anchor  func(*policydoc.Anchor)
		signers func(f *feed) []ssh.Signer
		want    error
	}{
		{"a head that the record does not hold", 5, func(*policydoc.Anchor) {}, func(f *feed) []ssh.Signer { return []ssh.Signer{f.p.phone} }, policydoc.ErrChain},
		{"another anchor", 1, func(a *policydoc.Anchor) { a.Hash = "sha256:other" }, func(f *feed) []ssh.Signer { return []ssh.Signer{f.p.phone} }, policydoc.ErrChain},
		{"a version with no signer", 1, func(*policydoc.Anchor) {}, func(*feed) []ssh.Signer { return nil }, policydoc.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeed(t)
			saved := f.savedOf(f.successor(), tc.signers(f)...)
			tc.anchor(&saved.Anchor)
			if err := f.rec.Save(t.Context(), tc.held, saved); !errors.Is(err, tc.want) {
				t.Errorf("Save = %v, want %v", err, tc.want)
			}
			if got, _, _ := f.rec.Load(t.Context()); got.Version != 1 || len(f.rec.steps) != 0 {
				t.Errorf("the record is at version %d with %d steps after a refused save, want version 1 and none", got.Version, len(f.rec.steps))
			}
		})
	}
}
