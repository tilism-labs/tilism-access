package recovery

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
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
	f := &feed{t: t, p: p, rec: newRecorder(anchor, lineOf(p.phone.PublicKey()), nil), anchor: anchor, last: first}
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
		if links, listings := f.rec.chain(); len(links) != 1 || links[0].Version != h.Head || len(listings) != 1 || listings[0].Version != h.Head {
			t.Errorf("the cut walk has %d links and %d listings, want the head's alone of each", len(links), len(listings))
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

func TestAWalksLinksGiveFindBaseTheBaseOfTheChainThatItFollowed(t *testing.T) {
	v := newVerifier(t)
	p := newPeople(t)
	r := signer(t, 9)
	first := p.first()
	addAdmin(&first, recoveryKey(r, "recovery"))
	renew := func(d *policydoc.Doc) { d.Expires++ }
	byR, merged := []ssh.Signer{r}, []ssh.Signer{p.phone, r}
	for _, tc := range []struct {
		name     string
		anchored []ssh.Signer
		after    []version
		want     uint64
	}{
		{name: "the anchored version that r signed", anchored: byR, want: 3},
		{name: "the anchored version that the phone signed with r's signature merged in", anchored: merged, want: 1},
		{name: "a version that r signed 2 after it", anchored: byR, after: []version{{renew, []ssh.Signer{p.phone}}, {renew, byR}}, want: 5},
		{name: "a version after it that the phone signed with r's signature merged in", anchored: byR, after: []version{{renew, merged}}, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newChain(t, first, []ssh.Signer{p.phone}, append([]version{{renew, []ssh.Signer{p.phone}}, {renew, tc.anchored}}, tc.after...)...)
			head := c.head(t, v, len(c.docs))
			lists := []*commonv1.Entry{c.list(t, p.phone, 3)}
			w, err := WalkChain(t.Context(), v, c.fetch, nil, lists, p.phone.PublicKey(), tenantID, &head, frozen)
			if err != nil {
				t.Fatalf("WalkChain: %v", err)
			}
			if base, err := FindBase(t.Context(), v, c.fetch, w.Links, nil); err != nil || base.Version != tc.want {
				t.Errorf("FindBase on the walk's links = version %d, %v, want version %d", base.Version, err, tc.want)
			}
		})
	}
}

func TestAWalkPastTheListingCapListsOnlyTheHead(t *testing.T) {
	f := newFeed(t)
	f.rec.listable = 2
	for _, host := range []string{"db1", "db2", "db3"} {
		f.next(func(d *policydoc.Doc) { d.Hosts = hostsNamed(t, host) }, f.p.phone)
	}
	if links, listings := f.rec.chain(); len(links) != 4 || len(listings) != 1 || listings[0].Version != 4 {
		t.Errorf("the walk has %d links and %d listings, want 4 and the head's alone", len(links), len(listings))
	}
}

func TestAWalkAtItsCapsHoldsItsChainAndTheSetsOfItsListingsInAtMost48MiB(t *testing.T) {
	if testing.Short() {
		t.Skip("heavy: runs in nightly.yml and at the release tag (build-sheets.md, Heavy tests)")
	}
	const perVersion, hostVersions = 4096, maxListed / 4096
	f := newFeed(t)
	signers := make([]ssh.Signer, bundle.MaxAdminKeys)
	for i := range signers {
		signers[i] = signer(t, uint32(2000+i))
	}
	before := heapInUse()
	f.next(func(d *policydoc.Doc) {
		for i := range bundle.MaxRecoveryKeys {
			addAdmin(d, recoveryKey(signer(t, uint32(2100+i)), "recovery-"+strconv.Itoa(i)))
		}
	}, signers...)
	for range MaxSteps - 1 - hostVersions {
		f.next(func(d *policydoc.Doc) { d.Expires++ }, signers...)
	}
	for k := range hostVersions {
		names := make([]string, perVersion)
		for i := range names {
			renamed := 0
			if i <= k {
				renamed = 1
			}
			names[i] = fmt.Sprintf("h%04d-v%d.%s", i, renamed, strings.Repeat("a", 55))
		}
		f.next(func(d *policydoc.Doc) { d.Hosts = hostsNamed(t, names...) }, signers...)
	}
	links, listings := f.rec.chain()
	sets := newHostChain(listings)
	after := heapInUse()
	held := after - min(before, after)
	t.Logf("%d links and %d listings, %d of them of %d hosts, hold %.1f MiB of heap with their sets", len(links), len(listings), hostVersions, perVersion, float64(held)/(1<<20))
	if len(links) != MaxSteps+1 || len(listings) != MaxSteps+1 || len(links[MaxSteps].Signers)+len(links[MaxSteps].Recovery) != 20 || held > 48<<20 {
		t.Errorf("the walk holds %d links and %d listings in %d bytes of heap, want %d of each in at most 48 MiB", len(links), len(listings), held, MaxSteps+1)
	}
	runtime.KeepAlive(f)
	runtime.KeepAlive(sets)
}

func hostsNamed(t testing.TB, names ...string) policydoc.Entries[policydoc.Host] {
	t.Helper()
	entries := make([]policydoc.Entry[policydoc.Host], 0, len(names))
	for _, name := range names {
		entries = append(entries, policydoc.Entry[policydoc.Host]{Name: name})
	}
	e, err := policydoc.NewEntries(entries...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
