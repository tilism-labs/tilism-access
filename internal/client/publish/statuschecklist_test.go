package publish

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestChecklistKeepOfNeverKeepsAWalkAboveTheCap(t *testing.T) {
	const maxItems = 2
	item := func(name string) keys.WalkedItem {
		return keys.WalkedItem{ID: keys.RestoreAgents, Name: name, Version: 4}
	}
	tests := []struct {
		name  string
		items []keys.WalkedItem
		over  bool
	}{
		{"a walk at the cap", []keys.WalkedItem{item("a"), item("b")}, false},
		{"a walk above the cap", []keys.WalkedItem{item("a"), item("b"), item("c")}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keep, over := checklistKeepOf(nil, keys.RemovalWalk{Version: 9, Items: tc.items}, true, nil, nil, maxItems)
			if over != tc.over || (keep == nil) != tc.over {
				t.Errorf("checklistKeepOf = %v and over %v, want over %v and a write only when not over", keep, over, tc.over)
			}
		})
	}
}

func TestAChecklistWriteSkipsAStateThatAnotherStatusWrote(t *testing.T) {
	read, other := &keys.RemovalWalk{Version: 5}, &keys.RemovalWalk{Version: 9}
	s := keys.State{RemovalWalk: other}
	keep := checklistKeep{read: read, walk: keys.RemovalWalk{Version: 7, Items: []keys.WalkedItem{{ID: keys.RestoreServers, Name: "db1", Version: 6}}}}
	if keep.apply(&s) || s.RemovalWalk != other {
		t.Errorf("a write over another status's walk changed the state to %+v, want the other walk kept", s.RemovalWalk)
	}
}

func readKeyList(d policydoc.Doc) []policydoc.ReadKey {
	var out []policydoc.ReadKey
	for _, k := range d.ReadKeys.All() {
		out = append(out, k)
	}
	return out
}

func restoreLines(st Status) []string {
	lines := []string{}
	for _, item := range st.Restore {
		lines = append(lines, strings.TrimSpace(item.ID+" "+nameOf(item)))
	}
	return lines
}

func walkedLines(t *testing.T, w *world) []string {
	t.Helper()
	walk := w.state(t).RemovalWalk
	if walk == nil {
		t.Fatal("the state keeps no walk of the chain")
	}
	lines := []string{}
	for _, it := range walk.Items {
		lines = append(lines, strings.TrimSpace(it.ID+" "+it.Name))
	}
	return lines
}

func TestStatusChecklistReadsTheChainAndKeepsEachServerThatTookTheRemoval(t *testing.T) {
	t.Parallel()
	w := statusWorld(t)
	read := newKeyLine(t)
	w.phonePublishes(t, func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: keyLineOf(t), Label: "ipad", Kind: "device"})...)
		d.ReadKeys = policydoc.NewList(append(readKeyList(*d), policydoc.ReadKey{Key: read, Device: "ipad"})...)
	})
	removal := w.phonePublishes(t, func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Label == "ipad" })...)
		d.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeyList(*d), func(k policydoc.ReadKey) bool { return k.Device == "ipad" })...)
	})
	if _, err := w.publishFile(t, "hosts: {web1: {tags: [web]}, web2: {}}\nroutine_sync_hours: 24\n"); err != nil {
		t.Fatal(err)
	}
	w.co.hostRuns(t, "web1", 1, nil)
	record := &keys.RemovalRecord{Label: "ipad", Lost: "SHA256:" + strings.Repeat("A", 43)}
	w.setState(t, func(s *keys.State) { s.Removal = record })

	st, err := w.publisher().Status(t.Context(), StatusAsk{Checklist: true})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := []string{"servers web2", "devices ipad"}
	if !slices.Equal(restoreLines(st), want) {
		t.Errorf("the checklist is %q, want %q: the server that is current is cleared, and the device that went with its read key is named", restoreLines(st), want)
	}
	if got, all := walkedLines(t, w), []string{"servers web1", "servers web2", "devices ipad"}; !slices.Equal(got, all) {
		t.Errorf("the state's walk holds %q, want %q: only an unlisted server's item leaves it", got, all)
	}
	cleared := []keys.Dismissal{{ID: keys.RestoreServers, Name: "web1", Version: w.headDoc(t).Version}}
	if got := w.state(t).Dismissed; !slices.Equal(got, cleared) {
		t.Errorf("the state records the dismissals %+v, want %+v: a server's clear is recorded as a dismissal at the head's version", got, cleared)
	}

	w.setState(t, func(s *keys.State) { s.Removal = nil })
	if _, err := w.publishFile(t, "hosts: {web1: {tags: [web, db]}, web2: {}}\nroutine_sync_hours: 24\n"); err != nil {
		t.Fatal(err)
	}
	w.setState(t, func(s *keys.State) { s.Removal = record })
	st, err = w.publisher().Status(t.Context(), StatusAsk{Checklist: true})
	if err != nil {
		t.Fatalf("Status after a later publish: %v", err)
	}
	if !slices.Equal(restoreLines(st), want) {
		t.Errorf("the checklist after a publish that leaves web1 behind is %q, want %q, with web1 still cleared (removal at version %d)", restoreLines(st), want, removal.Version)
	}
	w.setState(t, func(s *keys.State) { s.RemovalWalk = nil })
	st, err = w.publisher().Status(t.Context(), StatusAsk{Checklist: true})
	if err != nil {
		t.Fatalf("Status after the cached walk was dropped: %v", err)
	}
	if !slices.Equal(restoreLines(st), want) {
		t.Errorf("the checklist after the cached walk was dropped is %q, want %q, with web1 still cleared by its dismissal", restoreLines(st), want)
	}
}

func TestARemovalScanRefusesAChainThatEndsOnOtherBytesThanTheHead(t *testing.T) {
	t.Parallel()
	w := statusWorld(t)
	s := w.state(t)
	head, err := w.publisher().StateHead(t.Context(), w.paths, s)
	if err != nil {
		t.Fatal(err)
	}
	twin := head.Doc()
	twin.Expires++
	signedTwin := w.signed(t, twin, w.phone)
	fetch := func(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
		if version == head.Doc().Version {
			return signedTwin, true, nil
		}
		entry, ok := w.co.stored[version]
		return policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()}, ok, nil
	}
	anchor, err := followerAnchor(t.Context(), w.paths)
	if err != nil {
		t.Fatal(err)
	}
	scan := removalScan{verifier: w.verifier, fetch: fetch, anchor: anchor, tenant: s.Tenant, head: head, now: w.admin.Now()}
	if _, _, err := scan.walk(t.Context()); !errors.Is(err, policydoc.ErrChain) {
		t.Errorf("a scan over a chain that ends on a twin of the head = %v, want %v", err, policydoc.ErrChain)
	}
}

func TestStatusChecklistResumesFromTheWalkThatAnEarlierStatusKept(t *testing.T) {
	t.Parallel()
	otherSigner := newKeyLine(t)
	tests := []struct {
		name    string
		edit    func(*keys.RemovalWalk)
		dropped bool
		still   bool
		cut     bool
	}{
		{name: "a walk of an earlier head"},
		{name: "a walk whose hash is another document's", edit: func(w *keys.RemovalWalk) { w.Hash = policydoc.Hash([]byte("a fork")) }, dropped: true},
		{name: "a walk of a version above the head", edit: func(w *keys.RemovalWalk) { w.Version += 5 }, dropped: true},
		{name: "a walk from another anchor", edit: func(w *keys.RemovalWalk) { w.AnchorHash = policydoc.Hash([]byte("another anchor")) }, dropped: true},
		{name: "a walk whose signers do not verify its version", edit: func(w *keys.RemovalWalk) { w.Signers = []string{otherSigner} }, dropped: true},
		{name: "a walk of the head", still: true},
		{name: "a walk whose resume the network cuts", cut: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := statusWorld(t)
			read := newKeyLine(t)
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: keyLineOf(t), Label: "ipad", Kind: "device"})...)
				d.ReadKeys = policydoc.NewList(append(readKeyList(*d), policydoc.ReadKey{Key: read, Device: "ipad"})...)
			})
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Label == "ipad" })...)
				d.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeyList(*d), func(k policydoc.ReadKey) bool { return k.Device == "ipad" })...)
			})
			if _, err := w.publishFile(t, "hosts: {web1: {tags: [web]}, web2: {}}\nroutine_sync_hours: 24\n"); err != nil {
				t.Fatal(err)
			}
			first, err := w.publisher().Status(t.Context(), StatusAsk{Checklist: true})
			if err != nil {
				t.Fatalf("the first Status: %v", err)
			}
			cached := w.headDoc(t).Version
			if kept := w.state(t).RemovalWalk; kept == nil || kept.Version != cached || !slices.Contains(walkedLines(t, w), "devices ipad") {
				t.Fatalf("the first status kept a walk that is not to the head, version %d, with the device that the removal took", cached)
			}
			if !tc.still {
				if _, err := w.publishFile(t, "hosts: {web1: {tags: [web, db]}, web2: {}}\nroutine_sync_hours: 24\n"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.edit != nil {
				w.setState(t, func(s *keys.State) { tc.edit(s.RemovalWalk) })
			}
			var asked []uint64
			var mu sync.Mutex
			newHead := w.headDoc(t).Version
			record := func(version uint64) {
				mu.Lock()
				defer mu.Unlock()
				asked = append(asked, version)
				if tc.cut && version == newHead && slices.Index(asked, newHead) < len(asked)-1 {
					w.co.getPolicyFailsAt.Store(version)
				}
			}
			w.co.onGetPolicy.Store(&record)
			taken := func() []uint64 { mu.Lock(); defer mu.Unlock(); got := asked; asked = nil; return got }
			before := w.state(t).RemovalWalk

			if tc.still {
				if _, err := w.publisher().Status(t.Context(), StatusAsk{}); err != nil {
					t.Fatalf("the Status without the checklist: %v", err)
				}
				followed := taken()
				saved, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.StateFile))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.publisher().Status(t.Context(), StatusAsk{Checklist: true}); err != nil {
					t.Fatalf("the second Status: %v", err)
				}
				if got := taken(); !slices.Equal(got, followed) {
					t.Errorf("the status of an unchanged head asked for versions %v, want only the %v that status asks without the checklist", got, followed)
				}
				if now, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.StateFile)); err != nil || !bytes.Equal(now, saved) {
					t.Errorf("the status of an unchanged head rewrote the state (%v)", err)
				}
				return
			}
			second, err := w.publisher().Status(t.Context(), StatusAsk{Checklist: true})
			got := taken()
			if tc.cut {
				if err == nil || slices.Contains(got, 1) || !w.state(t).RemovalWalk.Equal(before) {
					t.Errorf("a cut resume = %v after asking for versions %v, want an error, no walk from version 1 and the kept walk as it was", err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("the second Status: %v", err)
			}
			lowest := cached
			if tc.dropped {
				lowest = 1
			}
			if slices.Min(got) != lowest {
				t.Errorf("the second status asked the service for versions %v, want the lowest to be %d", got, lowest)
			}
			if got, want := restoreLines(second), restoreLines(first); !slices.Equal(got, want) || !slices.Contains(got, "devices ipad") {
				t.Errorf("the second checklist is %q, want %q, with the device that the removal took", got, want)
			}
			head := w.state(t).Head
			if kept := w.state(t).RemovalWalk; kept == nil || kept.Version != head.Version || kept.Hash != head.Hash || !slices.Contains(walkedLines(t, w), "devices ipad") {
				t.Errorf("the state keeps a walk that is not to the head, version %d and hash %s, with the device that the removal took", head.Version, head.Hash)
			}
		})
	}
}
