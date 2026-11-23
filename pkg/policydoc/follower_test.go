package policydoc

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var (
	errDown = errors.New("the coordinator is down")
	errDisk = errors.New("the disk is full")
)

type link struct {
	Signed
	signers []string
}

type step struct {
	edit func(d *Doc)
	by   []int
}

func chain(t *testing.T, steps ...step) []link {
	t.Helper()
	d := baseDoc()
	out := make([]link, 0, len(steps))
	for i, s := range steps {
		s.edit(&d)
		d.Version = uint64(i + 1)
		if i > 0 {
			d.Previous = Hash(out[i-1].Doc)
		}
		raw := encoded(t, d)
		l := link{Signed: Signed{Doc: raw}}
		for _, n := range s.by {
			sig, err := sshsig.Sign(signerN(n), Namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			l.Sigs = append(l.Sigs, sig)
			l.signers = append(l.signers, keyN(n))
		}
		out = append(out, l)
	}
	return out
}

func anchorAt(t *testing.T, links []link, v uint64) Anchor {
	t.Helper()
	l := links[v-1]
	draft, err := ParseDraft(l.Doc)
	if err != nil {
		t.Fatal(err)
	}
	d := draft.DraftDoc()
	a := Anchor{Threshold: int(d.AdminThreshold), Version: v, Hash: Hash(l.Doc)} //nolint:gosec // the threshold is at most 15
	for _, k := range d.AdminKeys.All() {
		a.Keys = append(a.Keys, k.Key)
	}
	return a
}

func nothing(*Doc) {}

func narrowing(n int) func(d *Doc) { return func(d *Doc) { d.NarrowingKey = keyN(n) } }

func rotate(d *Doc) {
	d.AdminKeys = NewList(
		AdminKey{Key: keyN(40), Label: "laptop", Kind: "se"},
		AdminKey{Key: keyN(41), Label: "phone", Kind: "software"},
		AdminKey{Key: keyN(42), Label: "backup-1", Kind: "sk"},
	)
}

func rotating(t *testing.T) []link {
	return chain(t, step{nothing, []int{1, 2}}, step{rotate, []int{1, 2, 40, 41}}, step{narrowing(33), []int{40}}, step{narrowing(34), []int{41}})
}

type fakeCoordinator struct {
	docs     []link
	downFrom uint64
	asked    []uint64
}

func (c *fakeCoordinator) fetch(_ context.Context, version uint64) (Signed, bool, error) {
	c.asked = append(c.asked, version)
	switch {
	case c.downFrom != 0 && version >= c.downFrom:
		return Signed{}, false, errDown
	case version < 1 || version > uint64(len(c.docs)):
		return Signed{}, false, nil
	}
	return c.docs[version-1].Signed, true, nil
}

type fakeStore struct {
	saved *Saved
	saves int
	err   error
}

func storeWith(a Anchor) *fakeStore { return &fakeStore{saved: &Saved{Anchor: a}} }

func (s *fakeStore) Load(context.Context) (Saved, bool, error) {
	if s.saved == nil {
		return Saved{}, false, nil
	}
	return *s.saved, true, nil
}

func (s *fakeStore) Save(_ context.Context, held uint64, saved Saved) error {
	switch {
	case s.err != nil:
		return s.err
	case s.saved != nil && (s.saved.Anchor.Version != saved.Anchor.Version || s.saved.Anchor.Hash != saved.Anchor.Hash):
		return refuse(ErrChain, "the store holds another anchor than the caller's")
	case s.saved != nil && s.saved.Version != held:
		return refuse(ErrChain, "the store holds version %d, and the caller held %d", s.saved.Version, held)
	}
	s.saved, s.saves = &saved, s.saves+1
	return nil
}

func headVersion(f *Follower) uint64 {
	if f.head != nil {
		return f.head.Doc().Version
	}
	return 0
}

func TestFollowerWalksFromTheAnchorAcrossAKeyRotation(t *testing.T) {
	links := rotating(t)
	for _, row := range []struct {
		name     string
		walk     int
		wantHead []uint64
		wantMore []bool
	}{
		{"the cap is not reached", MaxWalk, []uint64{4, 4}, []bool{false, false}},
		{"the cap is 2", 2, []uint64{3, 4}, []bool{true, false}},
	} {
		t.Run(row.name, func(t *testing.T) {
			store := storeWith(anchorAt(t, links, 1))
			f, err := NewFollower(t.Context(), newVerifier(t), (&fakeCoordinator{docs: links}).fetch, store)
			if err != nil {
				t.Fatal(err)
			}
			f.walk = row.walk
			for i := range row.wantHead {
				more, err := f.Advance(t.Context(), now)
				if err != nil {
					t.Fatalf("call %d: %v", i+1, err)
				}
				if got := headVersion(f); got != row.wantHead[i] || more != row.wantMore[i] {
					t.Errorf("call %d: head is version %d and more is %v; want %d and %v", i+1, got, more, row.wantHead[i], row.wantMore[i])
				}
			}
			if store.saved == nil || store.saves != 4 {
				t.Errorf("the store was saved %d times; want once for each version", store.saves)
			}
		})
	}
}

func TestFollowerResumesFromTheLastSavedHeadAfterARestart(t *testing.T) {
	links := rotating(t)
	store := storeWith(anchorAt(t, links, 1))
	down := &fakeCoordinator{docs: links, downFrom: 3}
	f, err := NewFollower(t.Context(), newVerifier(t), down.fetch, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Advance(t.Context(), now); !errors.Is(err, errDown) {
		t.Fatalf("Advance = %v; want the coordinator's error", err)
	}
	if store.saves != 2 || headVersion(f) != 2 {
		t.Fatalf("the store was saved %d times and the head is version %d; want 2 and 2", store.saves, headVersion(f))
	}
	up := &fakeCoordinator{docs: links}
	f, err = NewFollower(t.Context(), newVerifier(t), up.fetch, store)
	if err != nil {
		t.Fatalf("NewFollower on the saved head: %v", err)
	}
	if _, err := f.Advance(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if want := []uint64{2, 3, 4, 5}; headVersion(f) != 4 || !slices.Equal(up.asked, want) {
		t.Errorf("the head is version %d, and the follower asked for %v; want 4 and %v", headVersion(f), up.asked, want)
	}
}

func TestFollowerRefuses(t *testing.T) {
	rotated := rotating(t)
	forked := chain(t, step{nothing, []int{1, 2}}, step{rotate, []int{1, 2, 40, 41}}, step{narrowing(35), []int{40}})
	otherFirst := chain(t, step{func(d *Doc) { d.Expires++ }, []int{1, 2}})
	replaceFirstKey := func(d *Doc) {
		d.AdminKeys = NewList(append([]AdminKey{{Key: keyN(50), Label: "laptop", Kind: "se"}}, items(d.AdminKeys)[1:]...)...)
	}
	addAdmin := func(d *Doc) {
		d.AdminKeys = NewList(append(items(d.AdminKeys), AdminKey{Key: keyN(30), Label: "tablet", Kind: "se"})...)
	}
	ousted := func(by ...int) []link {
		return chain(t, step{nothing, []int{1, 2}}, step{replaceFirstKey, []int{1, 2, 3}}, step{addAdmin, by})
	}
	skipped := slices.Clone(rotated[:3])
	skipped[2] = rotated[3]
	notAPolicy := append(chain(t, step{nothing, []int{1, 2}}), func() link {
		raw := []byte("not a policy document")
		sig, err := sshsig.Sign(signerN(30), Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		return link{Signed: Signed{Doc: raw, Sigs: [][]byte{sig}}}
	}())
	for _, row := range []struct {
		name      string
		served    []link
		anchored  []link
		savedFrom []link
		anchorAt  uint64
		saved     uint64
		recordVer uint64
		saveFails bool
		reanchor  bool
		noAnchor  bool
		noVersion bool
		want      error
		wantHead  uint64
	}{
		{name: "a third version signed by 2 keys of the second", served: ousted(2, 3), anchorAt: 2, wantHead: 3},
		{name: "a third version that the key that the second one ousted signs", served: ousted(1, 2), anchorAt: 2, want: ErrQuorum, wantHead: 2},
		{name: "a version that is no policy document and that only a key outside the head signs", served: notAPolicy, anchorAt: 1, want: sshsig.ErrUntrustedKey, wantHead: 1},
		{name: "a fetch that serves version 4 as version 3", served: skipped, anchorAt: 1, saved: 2, want: ErrChain, wantHead: 2},
		{name: "a coordinator that serves another document as the held version", served: forked, anchored: rotated, anchorAt: 1, saved: 3, want: ErrChain, wantHead: 3},
		{name: "a coordinator that serves another document as the anchored version", served: otherFirst, anchored: rotated, anchorAt: 1, want: ErrChain},
		{name: "a coordinator that holds no version of the anchor's", served: nil, anchored: rotated, anchorAt: 1, want: ErrChain},
		{name: "a store that holds a head below the anchor's version", served: rotated, anchorAt: 3, saved: 2, want: ErrChain},
		{name: "a store that holds a head at the anchor's version with another hash", served: rotated, anchored: otherFirst, savedFrom: rotated, anchorAt: 1, saved: 1, want: ErrChain},
		{name: "a record that names another version than its head's", served: rotated, anchorAt: 1, saved: 2, recordVer: 1, want: ErrInvalid},
		{name: "a store that the owner's device re-anchored after the follower loaded it", served: rotated, anchorAt: 1, reanchor: true, want: ErrChain},
		{name: "a store that holds no anchor", served: rotated, anchorAt: 1, noAnchor: true, want: ErrInvalid},
		{name: "an anchor that names no version", served: rotated, anchorAt: 1, noVersion: true, want: ErrInvalid},
		{name: "a store that fails to save", served: rotated, anchorAt: 1, saveFails: true, want: errDisk},
	} {
		t.Run(row.name, func(t *testing.T) {
			anchored, savedFrom := row.anchored, row.savedFrom
			if anchored == nil {
				anchored = row.served
			}
			if savedFrom == nil {
				savedFrom = anchored
			}
			anchor := anchorAt(t, anchored, row.anchorAt)
			if row.noVersion {
				anchor.Version, anchor.Hash = 0, ""
			}
			store := storeWith(anchor)
			if row.noAnchor {
				store = &fakeStore{}
			}
			if row.saved != 0 {
				held := savedFrom[row.saved-1]
				store.saved = &Saved{Anchor: anchor, Version: cmp.Or(row.recordVer, row.saved), Signed: held.Signed, Signers: held.signers}
			}
			if row.saveFails {
				store.err = errDisk
			}
			f, err := NewFollower(t.Context(), newVerifier(t), (&fakeCoordinator{docs: row.served}).fetch, store)
			if err == nil {
				if row.reanchor {
					store.saved = &Saved{Anchor: anchorAt(t, anchored, 2)}
				}
				_, err = f.Advance(t.Context(), now)
			}
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Errorf("the follower gave %v; want %v", err, row.want)
			}
			if f != nil && headVersion(f) != row.wantHead {
				t.Errorf("the head is version %d afterwards; want %d", headVersion(f), row.wantHead)
			}
		})
	}
}

func TestAFollowerThatAnotherOvertookCannotMoveTheStoreBackwards(t *testing.T) {
	links := rotating(t)
	store := storeWith(anchorAt(t, links, 1))
	coordinator := &fakeCoordinator{docs: links[:2]}
	behind, err := NewFollower(t.Context(), newVerifier(t), coordinator.fetch, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := behind.Advance(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	coordinator.docs = links
	ahead, err := NewFollower(t.Context(), newVerifier(t), coordinator.fetch, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ahead.Advance(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if _, err := behind.Advance(t.Context(), now); !errors.Is(err, ErrChain) {
		t.Errorf("Advance on a store that moved = %v; want ErrChain", err)
	}
	if headVersion(behind) != 2 || store.saved.Version != 4 {
		t.Errorf("the reader holds version %d and the store version %d; want 2 and 4", headVersion(behind), store.saved.Version)
	}
}

func TestHeadRefusesAnExpiredHead(t *testing.T) {
	links := chain(t, step{nothing, []int{1, 2}})
	expires := time.Unix(baseDoc().Expires, 0)
	for _, row := range []struct {
		name    string
		advance bool
		at      time.Time
		wantOK  bool
		want    error
	}{
		{"a follower that has not advanced", false, now, false, nil},
		{"a head that has not expired", true, expires.Add(-time.Second), true, nil},
		{"a head that expires now", true, expires, false, ErrExpired},
	} {
		t.Run(row.name, func(t *testing.T) {
			f, err := NewFollower(t.Context(), newVerifier(t), (&fakeCoordinator{docs: links}).fetch, storeWith(anchorAt(t, links, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if row.advance {
				if _, err := f.Advance(t.Context(), now); err != nil {
					t.Fatal(err)
				}
			}
			_, ok, err := f.Head(row.at)
			if !errors.Is(err, row.want) || (row.want == nil && err != nil) || ok != row.wantOK {
				t.Errorf("Head = ok %v and %v; want ok %v and %v", ok, err, row.wantOK, row.want)
			}
		})
	}
}

func TestAdvanceReadsNoExpiryOfTheVersionsItWalks(t *testing.T) {
	expiring := func(at int64) func(d *Doc) { return func(d *Doc) { d.Expires = at } }
	links := chain(t, step{nothing, []int{1, 2}}, step{expiring(1_800_000_000), []int{1, 2}}, step{expiring(1_900_000_000), []int{1, 2}})
	for _, row := range []struct {
		name string
		at   time.Time
		want error
	}{
		{"a version that expired after the next one superseded it", time.Unix(1_850_000_000, 0), nil},
		{"a last version that has expired", time.Unix(1_950_000_000, 0), ErrExpired},
	} {
		t.Run(row.name, func(t *testing.T) {
			f, err := NewFollower(t.Context(), newVerifier(t), (&fakeCoordinator{docs: links}).fetch, storeWith(anchorAt(t, links, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Advance(t.Context(), row.at); err != nil {
				t.Fatalf("Advance = %v; want the walk to reach version 3", err)
			}
			_, headOK, headErr := f.Head(row.at)
			held, heldOK := f.Held()
			if !errors.Is(headErr, row.want) || (row.want == nil && headErr != nil) || headOK != (row.want == nil) {
				t.Errorf("Head = ok %v and %v; want %v", headOK, headErr, row.want)
			}
			if !heldOK || held.Doc().Version != 3 {
				t.Errorf("Held = ok %v; want the version 3 head", heldOK)
			}
		})
	}
}

func TestNewFollowerRefusesAMissingDependency(t *testing.T) {
	links := chain(t, step{nothing, []int{1, 2}})
	var verifier sigdoc.Verifier = newVerifier(t)
	var fetch Fetch = (&fakeCoordinator{docs: links}).fetch
	var store Store = storeWith(anchorAt(t, links, 1))
	for _, row := range []struct {
		name  string
		v     sigdoc.Verifier
		fetch Fetch
		store Store
	}{
		{"no verifier", nil, fetch, store},
		{"no fetch", verifier, nil, store},
		{"no store", verifier, fetch, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := NewFollower(t.Context(), row.v, row.fetch, row.store); !errors.Is(err, ErrInvalid) {
				t.Errorf("NewFollower = %v; want ErrInvalid", err)
			}
		})
	}
}
