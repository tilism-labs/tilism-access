package policyarchive

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func chain(t *testing.T, fork bool) [][]byte {
	third := archivetest.Version{Agents: map[string]byte{"a": 1}}
	if fork {
		third.Agents = map[string]byte{"a": 1, "b": 2}
	}
	return archivetest.Chain(t,
		archivetest.Version{Agents: map[string]byte{"a": 1}},
		archivetest.Version{Agents: map[string]byte{"a": 1}},
		third,
		archivetest.Version{Agents: map[string]byte{"a": 1}})
}

func saved(t *testing.T, docs [][]byte, v uint64) policydoc.Saved {
	admin, _ := archivetest.Key(t, archivetest.AdminSeed)
	return policydoc.Saved{
		Anchor:  policydoc.Anchor{Keys: []string{admin}, Threshold: 1, Version: 1, Hash: policydoc.Hash(docs[0])},
		Version: v, Signed: policydoc.Signed{Doc: docs[v-1]},
	}
}

func follow(t *testing.T, s *Store, docs [][]byte, n uint64) {
	t.Helper()
	if err := s.WriteAnchor(t.Context(), saved(t, docs, 1).Anchor); err != nil {
		t.Fatal(err)
	}
	for v := uint64(1); v <= n; v++ {
		if err := s.Save(t.Context(), v-1, saved(t, docs, v)); err != nil {
			t.Fatal(err)
		}
	}
}

func checkedStore(t *testing.T) *Store {
	t.Helper()
	owner := t.TempDir()
	if err := os.MkdirAll(filepath.Join(owner, localstate.AuditDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner, localstate.AuditDir, localstate.AuditStateFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return New(owner)
}

func TestTheArchiveKeepsOnlyTheHeadWhileNoAuditStateExists(t *testing.T) {
	docs := chain(t, false)
	for _, tc := range []struct {
		name  string
		store func(t *testing.T) *Store
		want  []uint64
	}{
		{"no audit state", func(t *testing.T) *Store { return New(t.TempDir()) }, []uint64{4}},
		{"an audit state", checkedStore, []uint64{1, 2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.store(t)
			follow(t, s, docs, 4)
			got, err := s.Versions(t.Context(), 1)
			if err != nil || !slices.Equal(versionsOf(got), tc.want) {
				t.Errorf("versions %v, error %v; want %v", versionsOf(got), err, tc.want)
			}
		})
	}
}

func versionsOf(docs []policydoc.Doc) []uint64 {
	var out []uint64
	for _, d := range docs {
		out = append(out, d.Version)
	}
	return out
}

func TestVersionsReadsOnlyWhatTheRecordsChainNames(t *testing.T) {
	tests := []struct {
		name   string
		from   uint64
		change func(t *testing.T, s *Store, docs [][]byte)
		want   []uint64
	}{
		{name: "every version from the oldest asked to the head", from: 2, want: []uint64{2, 3, 4}},
		{
			name: "a version that the archive lacks ends the walk, so only the versions above it come back", from: 1,
			change: func(t *testing.T, s *Store, docs [][]byte) {
				if err := os.Remove(s.fileOf(t, 2, docs)); err != nil {
					t.Fatal(err)
				}
			},
			want: []uint64{3, 4},
		},
		{
			name: "a file named for the version's hash that holds the bytes of a fork is never read", from: 1,
			change: func(t *testing.T, s *Store, docs [][]byte) {
				if err := os.WriteFile(s.fileOf(t, 3, docs), chain(t, true)[2], 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want: []uint64{4},
		},
		{
			name: "a prune drops the versions below the one given", from: 1,
			change: func(t *testing.T, s *Store, _ [][]byte) {
				if err := s.Prune(3); err != nil {
					t.Fatal(err)
				}
			},
			want: []uint64{3, 4},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, docs := checkedStore(t), chain(t, false)
			follow(t, s, docs, 4)
			if tt.change != nil {
				tt.change(t, s, docs)
			}
			got, err := s.Versions(t.Context(), tt.from)
			if err != nil || !slices.Equal(versionsOf(got), tt.want) {
				t.Errorf("versions %v, error %v; want %v", versionsOf(got), err, tt.want)
			}
		})
	}
}

func (s *Store) fileOf(t *testing.T, v uint64, docs [][]byte) string {
	t.Helper()
	parsed, err := policydoc.ParseHash(policydoc.Hash(docs[v-1]))
	if err != nil {
		t.Fatal(err)
	}
	return s.file(v, parsed)
}

func TestSaveArchivesBeforeTheRecordAndSurvivesARefusedSave(t *testing.T) {
	t.Run("an archive that can't be written leaves the record as it was", func(t *testing.T) {
		owner, docs := t.TempDir(), chain(t, false)
		s := New(owner)
		follow(t, s, docs, 1)
		if err := os.RemoveAll(s.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.Save(t.Context(), 1, saved(t, docs, 2)); err == nil {
			t.Fatal("a save went through with no archive to write")
		}
		if rec, _, err := s.Load(t.Context()); err != nil || rec.Version != 1 {
			t.Errorf("the record is at version %d, error %v; want it left at 1", rec.Version, err)
		}
	})
	t.Run("a save that the record refuses leaves an extra file, and the next save goes through", func(t *testing.T) {
		s, docs := checkedStore(t), chain(t, false)
		follow(t, s, docs, 2)
		if err := s.Save(t.Context(), 1, saved(t, docs, 3)); !errors.Is(err, policydoc.ErrChain) {
			t.Fatalf("a save from the wrong version gave %v, want a chain refusal", err)
		}
		if err := s.Save(t.Context(), 2, saved(t, docs, 3)); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Versions(t.Context(), 1); err != nil || !slices.Equal(versionsOf(got), []uint64{1, 2, 3}) {
			t.Errorf("versions %v, error %v; want 1 to 3", versionsOf(got), err)
		}
	})
	t.Run("a record with no head has no version to read", func(t *testing.T) {
		s := New(t.TempDir())
		if _, err := s.Versions(t.Context(), 1); !errors.Is(err, ErrNoHead) {
			t.Errorf("versions of no record gave %v, want ErrNoHead", err)
		}
	})
}
