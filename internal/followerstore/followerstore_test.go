package followerstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/followerstore/anchororder/anchorordertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	anchorA = policydoc.Anchor{Keys: []string{"ssh-ed25519 AAAA"}, Threshold: 1, Version: 3, Hash: "sha256:aaaa"}
	anchorB = policydoc.Anchor{Keys: []string{"ssh-ed25519 AAAA"}, Threshold: 1, Version: 5, Hash: "sha256:bbbb"}
)

func headAt(a policydoc.Anchor, v uint64, label string) policydoc.Saved {
	return policydoc.Saved{
		Anchor: a, Version: v,
		Signed:  policydoc.Signed{Doc: []byte("document " + label), Sigs: [][]byte{[]byte("signature " + label)}},
		Signers: []string{"ssh-ed25519 BBBB"},
	}
}

func storeIn(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "head.json")
	return New(path), path
}

func TestSaveWritesTheNextHeadAndTheOwnersAnchorReplacesTheRecord(t *testing.T) {
	s, _ := storeIn(t)
	v3, v4 := headAt(anchorA, 3, "v3"), headAt(anchorA, 4, "v4")
	for _, step := range []struct {
		name string
		do   func() error
		want policydoc.Saved
	}{
		{"the owner's anchor", func() error { return s.WriteAnchor(t.Context(), anchorA) }, policydoc.Saved{Anchor: anchorA}},
		{"the first head", func() error { return s.Save(t.Context(), 0, v3) }, v3},
		{"the next head", func() error { return s.Save(t.Context(), 3, v4) }, v4},
		{"a new anchor over a head", func() error { return s.WriteAnchor(t.Context(), anchorB) }, policydoc.Saved{Anchor: anchorB}},
	} {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got, ok, err := s.Load(t.Context()); err != nil || !ok || !reflect.DeepEqual(got, step.want) {
			t.Fatalf("after %s, Load = %+v, %v, %v; want %+v", step.name, got, ok, err, step.want)
		}
	}
}

func TestTheRecordSavesOnlyForTheReaderThatHoldsIt(t *testing.T) {
	anchorordertest.SavesOnlyForTheReaderThatHoldsTheRecord(t, func(t *testing.T) anchorordertest.Store {
		s, _ := storeIn(t)
		return s
	})
}

func TestWriteAnchorRefusesAnAnchorThatDoesNotFollowTheRecord(t *testing.T) {
	anchorordertest.RefusesAnAnchorThatDoesNotFollowTheRecord(t, func(t *testing.T) anchorordertest.Store {
		s, _ := storeIn(t)
		return s
	})
}

func TestASaveAndAnAnchorRefuseADamagedRecordAndLeaveIt(t *testing.T) {
	for _, row := range []struct {
		name string
		do   func(*Store) error
	}{
		{"a save", func(s *Store) error { return s.Save(t.Context(), 0, headAt(anchorA, 3, "v3")) }},
		{"an anchor", func(s *Store) error { return s.WriteAnchor(t.Context(), anchorB) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path := storeIn(t)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(`{"Anchor":`), 0o600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own temp directory
			if err := row.do(s); !errors.Is(err, ErrDamaged) {
				t.Errorf("error = %v; want %v", err, ErrDamaged)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(before, after) { //nolint:gosec // G304: a file of the test's own temp directory
				t.Errorf("a refused write changed the record from %q to %q", before, after)
			}
		})
	}
}

func TestSaveGivesUpWhenTheContextEndsBeforeAPeerReleasesTheLock(t *testing.T) {
	s, _ := storeIn(t)
	err := s.locked(t.Context(), func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Save(ctx, 0, headAt(anchorA, 3, "v3")) }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Save error = %v; want the deadline", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Save was still waiting for the lock 5 s after its deadline")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadReportsNoRecordOnlyForNoFileAndRefusesADamagedOne(t *testing.T) {
	valid, err := os.ReadFile(writtenRecord(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name    string
		content []byte
		want    error
		ok      bool
	}{
		{"no file", nil, nil, false},
		{"a whole record", valid, nil, true},
		{"a record cut off by a crash", valid[:len(valid)/2], ErrDamaged, false},
		{"an empty file", []byte{}, ErrDamaged, false},
		{"a whole record in a file over the cap", append(bytes.Clone(valid), bytes.Repeat([]byte{' '}, maxFile)...), ErrDamaged, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path := storeIn(t)
			if row.content != nil {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, row.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, ok, err := s.Load(t.Context())
			if ok != row.ok || !errors.Is(err, row.want) {
				t.Errorf("Load = ok %v, error %v; want ok %v, error %v", ok, err, row.ok, row.want)
			}
		})
	}
}

func writtenRecord(t *testing.T) string {
	t.Helper()
	s, path := storeIn(t)
	if err := s.WriteAnchor(t.Context(), anchorA); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(t.Context(), 0, headAt(anchorA, 3, "v3")); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSaveLetsOneOfSeveralReadersAtTheSameHeadMoveTheRecord(t *testing.T) {
	s, _ := storeIn(t)
	if err := s.WriteAnchor(t.Context(), anchorA); err != nil {
		t.Fatal(err)
	}
	const readers = 8
	errs := make([]error, readers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range readers {
		wg.Go(func() {
			<-start
			errs[i] = s.Save(context.WithoutCancel(t.Context()), 0, headAt(anchorA, 3, fmt.Sprint(i)))
		})
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, policydoc.ErrChain):
			t.Errorf("a refused save returned %v; want ErrChain", err)
		}
	}
	if won != 1 {
		t.Errorf("%d of %d readers moved the record; want 1", won, readers)
	}
}
