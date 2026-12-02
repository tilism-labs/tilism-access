package cacmd

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestTheStatusFileSaysTheHeadThatTheRecordHolds(t *testing.T) {
	s := newSeeded(t)
	d := s.doc()
	signed := head(t, d, s.admin)
	a := s.seed.anchor(d.Version, policydoc.Hash(signed.Doc))
	next := d
	next.Version, next.Previous, next.RoutineCA, next.RoutineCAOperator, next.CAHost = d.Version+1, policydoc.Hash(signed.Doc), "", "", policydoc.CAHost{}
	for _, row := range []struct {
		name string
		head bool
		save bool
		want *Status
	}{
		{name: "a start whose record holds only the anchor"},
		{name: "a start whose record holds a head", head: true, want: &Status{RoutineCA: d.RoutineCA, Version: 3, V: 1}},
		{name: "a save after the start", head: true, save: true, want: &Status{Version: 4, V: 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			st := newSetup(t)
			st.cfg.StatusFile = filepath.Join(st.root, "status.json")
			store := followerstore.New(filepath.Join(st.cfg.StateDir, headName))
			must(t, store.WriteAnchor(t.Context(), a))
			if row.head {
				must(t, store.Save(t.Context(), 0, policydoc.Saved{Anchor: a, Version: 3, Signed: signed, Signers: s.seed.Keys}))
			}
			p, err := start(t.Context(), st.cfg, quiet, Options{Now: func() time.Time { return seedEpoch }})
			must(t, err)
			defer func() { must(t, p.close()) }()
			if row.save {
				saving := statusStore{Store: store, path: st.cfg.StatusFile, log: quiet}
				must(t, saving.Save(t.Context(), 3, policydoc.Saved{Anchor: a, Version: 4, Signed: head(t, next, s.admin), Signers: s.seed.Keys}))
			}
			raw, err := os.ReadFile(st.cfg.StatusFile)
			if row.want == nil {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the status file is %q (%v), want none", raw, err)
				}
				return
			}
			var got Status
			must(t, err)
			must(t, json.Unmarshal(raw, &got))
			fi, err := os.Stat(st.cfg.StatusFile)
			must(t, err)
			if got != *row.want || fi.Mode().Perm() != 0o644 {
				t.Errorf("the status file is %+v at mode %v, want %+v at 0644", got, fi.Mode().Perm(), *row.want)
			}
		})
	}
}

func TestAStatusWriteThatFailsRemovesTheLastFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	must(t, writeStatus(path, Status{RoutineCA: "ssh-ed25519 AAAA", Version: 3, V: statusVersion}))
	statusStore{path: path, log: quiet}.write(policydoc.Saved{Version: 4, Signed: policydoc.Signed{Doc: []byte("not a document")}})
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the status file of the earlier head is still there after a write that failed: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
