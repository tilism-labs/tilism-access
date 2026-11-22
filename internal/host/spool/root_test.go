//go:build unix

package spool

import (
	"maps"
	"os"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/citier"
)

func TestRootDrainRefusesAFileThatSyncDoesNotOwn(t *testing.T) {
	citier.Require(t)
	f := newFixture(t)
	f.l.SyncUID = 4242
	for _, c := range []struct {
		name string
		uid  int
	}{{"root", 0}, {"other", 4343}, {"sync", 4242}} {
		write(t, f.path("inbox", c.name), envelope(t, build))
		if err := os.Chown(f.path("inbox", c.name), c.uid, c.uid); err != nil {
			t.Fatal(err)
		}
	}
	r, err := f.open(t).Drain(build)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[Reason]int{RefusedOwner: 2}; len(r.Items) != 1 || !maps.Equal(r.Refused, want) {
		t.Errorf("%d items, refused %v; want 1 item, refused %v", len(r.Items), r.Refused, want)
	}
	if got := f.names(t, "inbox"); len(got) != 0 {
		t.Errorf("the inbox still holds %v", got)
	}
}
