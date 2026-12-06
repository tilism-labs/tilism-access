package cahosted

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	quiet = slog.New(slog.DiscardHandler)
	epoch = time.Unix(1_800_000_000, 0)
)

func tenantN(n int) string { return fmt.Sprintf("0b9c7a0e-5d41-4c1e-9a3b-%012x", n) }

func newPublicKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func lineOf(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func newAnchor(t testing.TB) policydoc.Anchor {
	t.Helper()
	return policydoc.Anchor{Keys: []string{lineOf(newPublicKey(t))}, Threshold: 1}
}

type counter struct {
	nopObserver
	mu      sync.Mutex
	evicted int
}

func (c *counter) Evicted() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evicted++
}

func openStore(t *testing.T, obs Observer) (*Store, string) {
	t.Helper()
	root := filepath.Join(sshsigtest.ScratchDir(t), "tenants")
	s, err := Open(root, os.Geteuid(), quiet, obs)
	if err != nil {
		t.Fatal(err)
	}
	return s, root
}

func reopen(t *testing.T, root string) *Store {
	t.Helper()
	s, err := Open(root, os.Geteuid(), quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func anchorAt(a policydoc.Anchor) policydoc.Anchor {
	a.Version, a.Hash = 5, "sha256:"+strings.Repeat("a", 64)
	return a
}

func mustBind(t *testing.T, s *Store, tenant string, at time.Time) PendingKey {
	t.Helper()
	p, err := s.Bind(tenant, newAnchor(t), at)
	if err != nil {
		t.Fatalf("bind %s: %v", tenant, err)
	}
	return p
}

func mustPromote(t *testing.T, s *Store, tenant string) Key {
	t.Helper()
	p, ok := s.Pending(tenant, epoch)
	if !ok {
		t.Fatalf("%s has no pending key", tenant)
	}
	if err := s.Promote(t.Context(), tenant, p.ID, anchorAt(p.Anchor)); err != nil {
		t.Fatalf("promote %s: %v", tenant, err)
	}
	return p.Key
}

func gone(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there (%v), and a destroyed key's directory is removed", dir, err)
	}
}

func TestBindMakesANewPendingKeyAndLeavesTheCurrentKey(t *testing.T) {
	s, root := openStore(t, nil)
	first := mustBind(t, s, tenantN(1), epoch)
	current := mustPromote(t, s, tenantN(1))
	second := mustBind(t, s, tenantN(1), epoch.Add(time.Minute))
	third := mustBind(t, s, tenantN(1), epoch.Add(2*time.Minute))
	got, ok := s.Current(tenantN(1))
	if first.ID != current.ID || !ok || got.ID != current.ID {
		t.Errorf("the current key is %v, want the key that was pending first (%v)", got.ID, first.ID)
	}
	if cur, pend := s.Counts(); cur != 1 || pend != 1 || second.ID == third.ID {
		t.Errorf("the store holds %d current and %d pending keys, and the 2nd and 3rd binds made the same key: %v; want 1, 1 and distinct keys", cur, pend, second.ID == third.ID)
	}
	gone(t, second.dir)
	again := reopen(t, root)
	if p, ok := again.Pending(tenantN(1), epoch); !ok || p.ID != third.ID {
		t.Errorf("a restart holds pending key %v, want %v", p.ID, third.ID)
	}
}

func TestBindBoundsTheKeysOverEveryTenant(t *testing.T) {
	for _, row := range []struct {
		name    string
		pending int
		current int
		run     func(t *testing.T, s *Store) error
		evicted int
		stored  []int
		want    error
	}{
		{"the oldest pending key makes room", 2, 10, func(t *testing.T, s *Store) error {
			mustBind(t, s, tenantN(1), epoch)
			mustBind(t, s, tenantN(2), epoch.Add(time.Second))
			_, err := s.Bind(tenantN(3), newAnchor(t), epoch.Add(2*time.Second))
			return err
		}, 1, []int{2, 3}, nil},
		{"a bind that replaces its own pending key evicts nothing", 2, 10, func(t *testing.T, s *Store) error {
			mustBind(t, s, tenantN(1), epoch)
			mustBind(t, s, tenantN(2), epoch.Add(time.Second))
			_, err := s.Bind(tenantN(1), newAnchor(t), epoch.Add(2*time.Second))
			return err
		}, 0, []int{1, 2}, nil},
		{"a tenant with no current key is refused at the cap of current keys", 10, 1, func(t *testing.T, s *Store) error {
			mustBind(t, s, tenantN(1), epoch)
			mustPromote(t, s, tenantN(1))
			_, err := s.Bind(tenantN(2), newAnchor(t), epoch)
			return err
		}, 0, nil, ErrFull},
		{"a promotion past the cap of current keys destroys the pending key", 10, 1, func(t *testing.T, s *Store) error {
			mustBind(t, s, tenantN(1), epoch)
			mustBind(t, s, tenantN(2), epoch)
			mustPromote(t, s, tenantN(1))
			p, _ := s.Pending(tenantN(2), epoch)
			return s.Promote(t.Context(), tenantN(2), p.ID, anchorAt(p.Anchor))
		}, 0, nil, ErrFull},
		{"a tenant with a current key is not refused at the cap", 10, 1, func(t *testing.T, s *Store) error {
			mustBind(t, s, tenantN(1), epoch)
			mustPromote(t, s, tenantN(1))
			_, err := s.Bind(tenantN(1), newAnchor(t), epoch)
			return err
		}, 0, []int{1}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			c := &counter{}
			s, _ := openStore(t, c)
			s.maxPending, s.maxCurrent = row.pending, row.current
			if err := row.run(t, s); !errors.Is(err, row.want) || (row.want == nil && err != nil) {
				t.Fatalf("the last bind = %v, want %v", err, row.want)
			}
			var held []int
			for n := 1; n <= 3; n++ {
				if _, ok := s.Pending(tenantN(n), epoch); ok {
					held = append(held, n)
				}
			}
			if c.evicted != row.evicted || fmt.Sprint(held) != fmt.Sprint(row.stored) {
				t.Errorf("%d evictions and pending keys of tenants %v; want %d and %v", c.evicted, held, row.evicted, row.stored)
			}
		})
	}
}

func TestBindRefusesAnAnchorOrATenantThatBreaksTheRules(t *testing.T) {
	good := newAnchor(t)
	twice := policydoc.Anchor{Keys: []string{good.Keys[0], good.Keys[0]}, Threshold: 1}
	for _, row := range []struct {
		name   string
		tenant string
		anchor policydoc.Anchor
		want   error
	}{
		{"a threshold of 0", tenantN(1), policydoc.Anchor{Keys: good.Keys}, policydoc.ErrQuorum},
		{"a key twice", tenantN(1), twice, policydoc.ErrKey},
		{"a tenant that is no UUID", "tenant-1", good, policydoc.ErrInvalid},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _ := openStore(t, nil)
			if _, err := s.Bind(row.tenant, row.anchor, epoch); !errors.Is(err, row.want) {
				t.Errorf("Bind = %v, want %v", err, row.want)
			}
			if cur, pend := s.Counts(); cur != 0 || pend != 0 || len(s.Tenants()) != 0 {
				t.Errorf("the store holds %d current and %d pending keys after a refusal", cur, pend)
			}
		})
	}
}

func TestAPendingKeyLivesFor24HoursAndSignsNothingAfter(t *testing.T) {
	s, _ := openStore(t, nil)
	p := mustBind(t, s, tenantN(1), epoch)
	if _, ok := s.Pending(tenantN(1), epoch.Add(PendingLife-time.Second)); !ok {
		t.Error("a pending key is gone 1 s before its life ends")
	}
	if _, ok := s.Pending(tenantN(1), epoch.Add(PendingLife)); ok {
		t.Error("a pending key whose life has ended is still offered")
	}
	if n := s.Sweep(epoch.Add(PendingLife)); n != 1 || len(s.Tenants()) != 0 {
		t.Errorf("Sweep destroyed %d keys and %d tenants remain; want 1 and 0", n, len(s.Tenants()))
	}
	gone(t, p.dir)
}

func TestPromoteIsOneWriteThatLeavesTheOldStateOrTheNew(t *testing.T) {
	errDisk := errors.New("the disk failed")
	for _, row := range []struct {
		name    string
		fail    func(s *Store)
		wantErr bool
		newKey  bool
	}{
		{"the anchor cannot be written", func(s *Store) {
			s.ops.writeAnchor = func(context.Context, string, policydoc.Anchor) error { return errDisk }
		}, true, false},
		{"slots.json cannot be replaced", func(s *Store) {
			s.ops.write = func(path string, data []byte) error {
				if filepath.Base(path) == slotsName {
					return errDisk
				}
				return localstate.WriteFile(path, data)
			}
		}, true, false},
		{"the old key cannot be removed", func(s *Store) { s.ops.removeAll = func(string) error { return errDisk } }, false, true},
		{"no step fails", func(*Store) {}, false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, root := openStore(t, nil)
			old := mustBind(t, s, tenantN(1), epoch)
			mustPromote(t, s, tenantN(1))
			next := mustBind(t, s, tenantN(1), epoch)
			row.fail(s)
			err := s.Promote(t.Context(), tenantN(1), next.ID, anchorAt(next.Anchor))
			if (err != nil) != row.wantErr {
				t.Fatalf("Promote = %v, want an error: %v", err, row.wantErr)
			}
			restarted := reopen(t, root)
			cur, ok := restarted.Current(tenantN(1))
			wantCurrent, wantPending := old.ID, next.ID
			if row.newKey {
				wantCurrent, wantPending = next.ID, ""
			}
			pend, hasPending := restarted.Pending(tenantN(1), epoch)
			if !ok || cur.ID != wantCurrent || (pend.ID != wantPending) || hasPending != (wantPending != "") {
				t.Fatalf("a restart holds current %v and pending %v; want %v and %q", cur.ID, pend.ID, wantCurrent, wantPending)
			}
			if row.newKey {
				if saved, held, err := followerstore.New(cur.HeadFile()).Load(t.Context()); err != nil || !held || saved.Anchor.Version != 5 {
					t.Errorf("the new current key's record is %+v (found: %v, %v); want the anchor at version 5", saved.Anchor, held, err)
				}
				gone(t, old.dir)
			}
		})
	}
}
