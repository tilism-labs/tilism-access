package cahosted

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func count(k *Key) int {
	if k == nil {
		return 0
	}
	return 1
}

func countPending(p *PendingKey) int {
	if p == nil {
		return 0
	}
	return 1
}

// destroy removes the directory of a key that nothing names any more. A removal that fails is logged and left for the
// next [Open], which removes a directory that no slots.json names.
func (s *Store) destroy(dir string) {
	if dir == "" {
		return
	}
	if err := s.ops.removeAll(dir); err != nil {
		s.log.Warn("a destroyed key's directory is not removed, and the next start removes it", slog.String("error", err.Error()))
	}
}

func dirOfPending(p *PendingKey) string {
	if p == nil {
		return ""
	}
	return p.dir
}

func dirOfKey(k *Key) string {
	if k == nil {
		return ""
	}
	return k.dir
}

// evictOldest destroys the pending key with the oldest bind job, which makes room for another. Equal times go by tenant ID, so
// the choice is the same for every run. The caller holds s.mu.
func (s *Store) evictOldest() error {
	oldest := ""
	var at time.Time
	for tenant, st := range s.tenants {
		if st.pending == nil {
			continue
		}
		if b := st.pending.Bound; oldest == "" || b.Before(at) || (b.Equal(at) && tenant < oldest) {
			oldest, at = tenant, b
		}
	}
	if oldest == "" {
		return nil
	}
	if err := s.dropPending(oldest); err != nil {
		return err
	}
	s.obs.Evicted()
	s.log.Warn("the oldest pending key is destroyed to make room for a bind job", slog.String("tenant", oldest))
	return nil
}

// dropPending destroys the tenant's pending key and keeps its current key. The caller holds s.mu.
func (s *Store) dropPending(tenant string) error {
	st := s.tenants[tenant]
	if st == nil || st.pending == nil {
		return nil
	}
	old := st.pending
	if err := s.commit(tenant, st, st.current, nil); err != nil {
		return err
	}
	s.destroy(old.dir)
	return nil
}

// Sweep destroys every pending key whose bind job is [PendingLife] old at now, and returns how many. It is the store's
// only clock, though a pending key that is due is already invisible to [Store.Pending].
func (s *Store) Sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for tenant, st := range s.tenants {
		if st.pending == nil || now.Before(st.pending.Bound.Add(PendingLife)) {
			continue
		}
		if err := s.dropPending(tenant); err != nil {
			s.log.Warn("an expired pending key is not destroyed", slog.String("tenant", tenant), slog.String("error", err.Error()))
			continue
		}
		n++
		s.log.Info("a pending key lived its life and is destroyed", slog.String("tenant", tenant))
	}
	return n
}

func (s *Store) Tenants() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.tenants))
	for tenant := range s.tenants {
		out = append(out, tenant)
	}
	slices.Sort(out)
	return out
}

func (s *Store) Counts() (current, pending int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nCurrent, s.nPending
}

func (s *Store) Current(tenant string) (Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.tenants[tenant]; st != nil && st.current != nil {
		return *st.current, true
	}
	return Key{}, false
}

// Pending is the tenant's pending key, and false when it holds none or its [PendingLife] has ended at now, which signs
// nothing.
func (s *Store) Pending(tenant string, now time.Time) (PendingKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tenants[tenant]
	if st == nil || st.pending == nil || !now.Before(st.pending.Bound.Add(PendingLife)) {
		return PendingKey{}, false
	}
	return *st.pending, true
}

// NoteTried records that the pending key id of tenant was tried at the stored head's version, so that no try is made again
// until the head moves. It is [ErrGone] for a key that is not pending any more.
func (s *Store) NoteTried(tenant, id string, version uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tenants[tenant]
	if st == nil || st.pending == nil || st.pending.ID != id {
		return ErrGone
	}
	p := *st.pending
	p.Tried = version
	if err := s.writePending(p); err != nil {
		return err
	}
	st.pending = &p
	return nil
}

// Promote makes the pending key id of tenant its current key under anchor and destroys the old current key; a key that is
// not pending any more is [ErrGone], and a tenant with no current key while the store holds [MaxCurrent] is [ErrFull]. The
// new anchor is written to the pending key's record before the swap, which is 1 replacement of slots.json, so a crash
// never leaves a key with another's anchor.
func (s *Store) Promote(ctx context.Context, tenant, id string, anchor policydoc.Anchor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tenants[tenant]
	if st == nil || st.pending == nil || st.pending.ID != id {
		return ErrGone
	}
	if st.current == nil && s.nCurrent >= s.maxCurrent {
		if err := s.dropPending(tenant); err != nil {
			return err
		}
		s.log.Warn("a pending key is destroyed: the hosted CA holds as many current keys as it may", slog.String("tenant", tenant))
		return ErrFull
	}
	next := st.pending.Key
	if err := s.writeRecord(ctx, next, anchor); err != nil {
		return err
	}
	old, oldPending := st.current, st.pending
	if err := s.commit(tenant, st, &next, nil); err != nil {
		return err
	}
	s.destroy(dirOfKey(old))
	s.log.Info("a pending key is current", slog.String("tenant", tenant), slog.String("key", next.ID), slog.Uint64("version", anchor.Version))
	if err := s.ops.removeAll(filepath.Join(oldPending.dir, pendingName)); err != nil {
		s.log.Warn("a promoted key's pending.json is not removed", slog.String("error", err.Error()))
	}
	return nil
}

// writeRecord writes the anchor's record into k's own directory, over any record that an earlier try left there,
// because nothing followed that record while the key was pending.
func (s *Store) writeRecord(ctx context.Context, k Key, anchor policydoc.Anchor) error {
	if err := os.Remove(k.HeadFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cahosted: %w", err)
	}
	if err := s.ops.writeAnchor(ctx, k.HeadFile(), anchor); err != nil {
		return fmt.Errorf("cahosted: the new anchor: %w", err)
	}
	return nil
}
