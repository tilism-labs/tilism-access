package publish

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestTheOwnersRecordIsWrittenOnlyWithTheVersionsArchived(t *testing.T) {
	t.Parallel()
	twoAhead := func(t *testing.T) *world {
		w := publishedWorld(t)
		dir := filepath.Join(w.paths.Owner, localstate.AuditDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, localstate.AuditStateFile), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		return w
	}
	tests := []struct {
		name string
		run  func(t *testing.T) *world
		want []uint64
	}{
		{"a publish that follows 2 versions of another device first", func(t *testing.T) *world {
			w := twoAhead(t)
			w.writePolicy(t, changedFile)
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			return w
		}, []uint64{1, 2, 3, 4}},
		{"a read that walks 2 versions and records the newest", func(t *testing.T) *world {
			w := twoAhead(t)
			s := w.state(t)
			read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
			if err != nil {
				t.Fatal(err)
			}
			p := w.publisher()
			f, err := p.FollowToRead(t.Context(), w.paths, w.co.service, &s, read.Read)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.KeepRead(t.Context(), w.paths, &s, f); err != nil {
				t.Fatal(err)
			}
			return w
		}, []uint64{1, 2, 3}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.run(t)
			docs, err := policyarchive.New(w.paths.Owner).Versions(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			var got []uint64
			for _, d := range docs {
				got = append(got, d.Version)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("the archive reads back versions %v, want %v", got, tc.want)
			}
		})
	}
}
