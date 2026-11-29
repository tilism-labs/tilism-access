package report

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

type markStore struct {
	mark, proof uint64
	haveProof   bool
	stores      int
	failStore   bool
}

func (s *markStore) TimeMark(context.Context) (uint64, error) { return s.mark, nil }
func (s *markStore) LastVerifiedSync(context.Context) (uint64, bool, error) {
	return s.proof, s.haveProof, nil
}

func (s *markStore) SetTimeMark(_ context.Context, m uint64) error {
	if s.failStore {
		return errors.New("disk full")
	}
	s.mark, s.stores = m, s.stores+1
	return nil
}

func TestAdvanceMarkNeverDecreasesAndStopsBehindTheLastSyncProof(t *testing.T) {
	const window = 600
	for _, c := range []struct {
		name       string
		store      markStore
		syncKeys   bool
		now        int64
		want       uint64
		wantStores int
	}{
		{"a host with no sync keys follows the clock", markStore{mark: 100}, false, 200, 200, 1},
		{"a clock turned back leaves the mark where it was", markStore{mark: 200}, false, 100, 200, 0},
		{"a clock that ran fast stops at the proof's ts and the window", markStore{mark: 100, proof: 1000, haveProof: true}, true, 1 << 40, 1000 + window, 1},
		{"a clock behind the bound is followed", markStore{mark: 100, proof: 1000, haveProof: true}, true, 1200, 1200, 1},
		{"a mark that is already past the bound is kept, not lowered", markStore{mark: 5000, proof: 1000, haveProof: true}, true, 1 << 40, 5000, 0},
		{"no verified proof yet, so the mark is held where it was", markStore{mark: 100}, true, 1 << 40, 100, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := bundle.Grants{}
			if c.syncKeys {
				g.SyncKeys = bundle.NewList("ssh-ed25519 AAAA")
			}
			got, err := AdvanceMark(t.Context(), &c.store, time.Unix(c.now, 0), g)
			if err != nil || got != c.want || c.store.mark != c.want || c.store.stores != c.wantStores {
				t.Errorf("AdvanceMark = %d, %v; stored mark %d after %d writes; want %d after %d writes", got, err, c.store.mark, c.store.stores, c.want, c.wantStores)
			}
		})
	}
}

func TestAdvanceMarkReportsAStoreThatFailsAndNeverAnAdvancedMark(t *testing.T) {
	s := markStore{mark: 100, failStore: true}
	if got, err := AdvanceMark(t.Context(), &s, time.Unix(200, 0), bundle.Grants{}); err == nil || got != 0 {
		t.Errorf("AdvanceMark = %d, %v; want 0 and the store's error, since a mark that is not durable must not be read", got, err)
	}
}

// A kept rejection is a hash with its version or neither, and a document hash, so no report names a document that the
// host cannot have judged.
func TestAMarkWithAHalfOrBadRejectionIsDamage(t *testing.T) {
	hash := `"sha256:` + strings.Repeat("ab", 32) + `"`
	for name, raw := range map[string]string{
		"a hash with no version":    `{"rejected_hash":` + hash + `}`,
		"a version with no hash":    `{"rejected_version":2}`,
		"a hash that is not a hash": `{"rejected_hash":"sha256:ab","rejected_version":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			if m, err := DecodeMark([]byte(raw)); err == nil {
				t.Errorf("DecodeMark(%s) = %+v; want a refusal", raw, m)
			}
		})
	}
}
