// Package cahosted is the hosted routine CA's keys and what it does with them: the store of each managed tenant's current
// and pending key, the walk by which a pending key becomes current, the binder that answers bind jobs, and the host that
// runs the relays.
package cahosted

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	// MaxPending is the most pending keys that the hosted CA holds over every tenant together, and MaxCurrent the most
	// current ones.
	MaxPending = 4096
	MaxCurrent = 65536
	// PendingLife is how long a pending key lives without a head that makes it current.
	PendingLife = 24 * time.Hour
)

// ErrFull is a bind job for a tenant that holds no current key while the hosted CA holds [MaxCurrent], which the hosted CA
// refuses with REFUSAL_INVALID.
var ErrFull = errors.New("cahosted: the hosted CA holds as many current keys as it may")

// ErrGone is a pending key that a promotion names and the store no longer holds as that tenant's pending key, because a
// bind job replaced it, the bounds evicted it or its 24 hours ended.
var ErrGone = errors.New("cahosted: the key is not the tenant's pending key any more")

// slots.json is the 1 file that a bind job or a promotion writes to change which key is current or pending. A key's
// directory holds its key, its record and its spends and is made and destroyed whole, so that no write mixes the record
// of 1 key with another's.
const (
	slotsName   = "slots.json"
	keyName     = "key"
	pendingName = "pending.json"
	headName    = "head.json"
	spendsName  = "spends"
	maxSmall    = 1 << 20
)

type Key struct {
	// ID is the key's directory name, 32 lower-case hex digits that the store drew at random.
	ID     string
	Signer ssh.Signer
	dir    string
}

// HeadFile is the record of the key's policy chain, a [followerstore] file that exists once the key is current.
func (k Key) HeadFile() string { return filepath.Join(k.dir, headName) }

// SpendsDir is the key's spend store. A destroyed key takes its spends with it, and no certificate that it signed is
// good under the next key.
func (k Key) SpendsDir() string { return filepath.Join(k.dir, spendsName) }

type PendingKey struct {
	Key
	// Anchor is the admin keys and threshold of the bind job, at no version: the hosted CA's only root of trust for the
	// tenant until a head makes the key current.
	Anchor policydoc.Anchor
	// Tried is the version of the stored head at which the key was last tried, 0 for none.
	Tried uint64
	Bound time.Time
}

type slotsFile struct {
	Current string `json:"current,omitempty"`
	Pending string `json:"pending,omitempty"`
}

type pendingFile struct {
	AdminKeys []string `json:"admin_keys"`
	Threshold int      `json:"threshold"`
	Bound     int64    `json:"bound"`
	Tried     uint64   `json:"tried,omitempty"`
}

type tenantState struct {
	current *Key
	pending *PendingKey
}

type ops struct {
	write       func(path string, data []byte) error
	writeAnchor func(ctx context.Context, path string, a policydoc.Anchor) error
	removeAll   func(path string) error
}

// Store holds every tenant's keys. It is safe for concurrent use, and its directory belongs to 1 process, which the caller
// holds by the state directory's lock.
type Store struct {
	root string
	uid  int
	log  *slog.Logger
	ops  ops
	obs  Observer

	mu                     sync.Mutex
	tenants                map[string]*tenantState
	nCurrent               int
	nPending               int
	maxCurrent, maxPending int
}

// Open reads the tenant tree at root, which [cakey.OpenDir] must accept for the user uid. A tenant whose files cannot be
// read is logged and skipped, and a key's directory that no slots.json names, which a crash left, is removed.
func Open(root string, uid int, log *slog.Logger, obs Observer) (*Store, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("cahosted: %w", err)
	}
	d, err := cakey.OpenDir(root, uid)
	if err != nil {
		return nil, err
	}
	if err := d.Close(); err != nil {
		return nil, fmt.Errorf("cahosted: %w", err)
	}
	s := &Store{root: root, uid: uid, log: log, maxCurrent: MaxCurrent, maxPending: MaxPending, obs: obsOr(obs), tenants: map[string]*tenantState{},
		ops: ops{write: localstate.WriteFile, writeAnchor: writeAnchor, removeAll: os.RemoveAll}}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("cahosted: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || !names.ValidTenant(e.Name()) {
			log.Warn("the tenant tree holds an entry that is no tenant, which the hosted CA skips", slog.String("name", e.Name()))
			continue
		}
		if err := s.load(e.Name()); err != nil {
			log.Error("a tenant's keys cannot be read, and the hosted CA skips the tenant", slog.String("tenant", e.Name()), slog.String("error", err.Error()))
		}
	}
	return s, nil
}

func (s *Store) tenantDir(tenant string) string { return filepath.Join(s.root, tenant) }

func (s *Store) load(tenant string) error {
	dir := s.tenantDir(tenant)
	raw, err := localstate.ReadFile(filepath.Join(dir, slotsName), maxSmall)
	var slots slotsFile
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// A tenant dir that a crash left before its first slots.json holds no key that was ever named.
	case err != nil:
		return err
	default:
		if err := localstate.DecodeJSON(raw, &slots); err != nil {
			return err
		}
	}
	st := &tenantState{}
	if slots.Current != "" {
		k, err := s.loadKey(dir, slots.Current)
		if err != nil {
			return fmt.Errorf("the current key: %w", err)
		}
		st.current = &k
	}
	if slots.Pending != "" {
		p, err := s.loadPending(dir, slots.Pending)
		if err != nil {
			s.log.Warn("a pending key is not readable, and is destroyed", slog.String("tenant", tenant), slog.String("error", err.Error()))
			slots.Pending = ""
			if err := s.writeSlots(tenant, st.current, nil); err != nil {
				return err
			}
		} else {
			st.pending = &p
		}
	}
	if err := s.sweepOrphans(dir, slots); err != nil {
		return err
	}
	s.adopt(tenant, st)
	return nil
}

// adopt takes st as the tenant's state and counts its keys. When the tenant holds no key its directory is removed.
func (s *Store) adopt(tenant string, st *tenantState) {
	if st.current == nil && st.pending == nil {
		s.destroy(s.tenantDir(tenant))
		return
	}
	s.tenants[tenant] = st
	s.nCurrent += count(st.current)
	s.nPending += countPending(st.pending)
}

// sweepOrphans removes every entry of the tenant's directory that slots does not name, a temporary file of a write that a
// crash cut short included.
func (s *Store) sweepOrphans(dir string, slots slotsFile) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		keep := name == slotsName || (e.IsDir() && name != "" && (name == slots.Current || name == slots.Pending))
		if keep {
			continue
		}
		if err := s.ops.removeAll(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	return nil
}

// loadKey loads the key whose directory is id in dir, through [cakey.LoadFile], which refuses a key file that is not the CA
// user's own private file.
func (s *Store) loadKey(dir, id string) (Key, error) {
	if !names.ValidHex16(id) {
		return Key{}, fmt.Errorf("the key name %q is not 32 lower-case hex digits", id)
	}
	kd := filepath.Join(dir, id)
	signer, err := cakey.LoadFile(filepath.Join(kd, keyName), s.uid, names.FileCAKey)
	if err != nil {
		return Key{}, err
	}
	return Key{ID: id, Signer: signer, dir: kd}, nil
}

func (s *Store) loadPending(dir, id string) (PendingKey, error) {
	k, err := s.loadKey(dir, id)
	if err != nil {
		return PendingKey{}, err
	}
	raw, err := localstate.ReadFile(filepath.Join(k.dir, pendingName), maxSmall)
	if err != nil {
		return PendingKey{}, err
	}
	var f pendingFile
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return PendingKey{}, err
	}
	a := policydoc.Anchor{Keys: f.AdminKeys, Threshold: f.Threshold}
	if err := policydoc.CheckAnchor(a); err != nil {
		return PendingKey{}, err
	}
	return PendingKey{Key: k, Anchor: a, Tried: f.Tried, Bound: time.Unix(f.Bound, 0)}, nil
}

// Bind makes a new key into tenant's pending slot under anchor, which replaces and destroys the key that the slot held and
// never touches the current key. It refuses with [ErrFull] a tenant that holds no current key while the hosted CA holds
// [MaxCurrent], and with a [policydoc.CheckAnchor] refusal a bad anchor. The new key is named by slots.json before the old
// one is destroyed, so a crash never leaves none.
func (s *Store) Bind(tenant string, anchor policydoc.Anchor, now time.Time) (PendingKey, error) {
	if !names.ValidTenant(tenant) {
		return PendingKey{}, fmt.Errorf("%w: %q is no tenant ID", policydoc.ErrInvalid, tenant)
	}
	if err := policydoc.CheckAnchor(anchor); err != nil {
		return PendingKey{}, err
	}
	anchor.Version, anchor.Hash = 0, ""
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.tenants[tenant]
	if st == nil {
		st = &tenantState{}
	}
	if st.current == nil && s.nCurrent >= s.maxCurrent {
		return PendingKey{}, ErrFull
	}
	if st.pending == nil && s.nPending >= s.maxPending {
		if err := s.evictOldest(); err != nil {
			return PendingKey{}, err
		}
	}
	p, err := s.makePending(tenant, anchor, now)
	if err != nil {
		return PendingKey{}, err
	}
	old := st.pending
	if err := s.commit(tenant, st, st.current, &p); err != nil {
		_ = s.ops.removeAll(p.dir)
		return PendingKey{}, err
	}
	s.destroy(dirOfPending(old))
	s.log.Info("a pending key is made", slog.String("tenant", tenant), slog.String("key", p.ID), slog.Bool("replaced", old != nil))
	return p, nil
}

// makePending makes a key and its pending.json in a new directory of the tenant. Nothing names the directory yet.
func (s *Store) makePending(tenant string, anchor policydoc.Anchor, now time.Time) (PendingKey, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return PendingKey{}, fmt.Errorf("cahosted: the key name: %w", err)
	}
	dir, kd := s.tenantDir(tenant), filepath.Join(s.tenantDir(tenant), hex.EncodeToString(id))
	for _, d := range []string{dir, kd} {
		if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return PendingKey{}, fmt.Errorf("cahosted: %w", err)
		}
	}
	signer, err := cakey.CreateFile(filepath.Join(kd, keyName))
	if err != nil {
		_ = s.ops.removeAll(kd)
		return PendingKey{}, err
	}
	p := PendingKey{Key: Key{ID: hex.EncodeToString(id), Signer: signer, dir: kd}, Anchor: anchor, Bound: now}
	if err := s.writePending(p); err != nil {
		_ = s.ops.removeAll(kd)
		return PendingKey{}, err
	}
	return p, nil
}

func (s *Store) writePending(p PendingKey) error {
	raw, err := json.Marshal(pendingFile{AdminKeys: p.Anchor.Keys, Threshold: p.Anchor.Threshold, Bound: p.Bound.Unix(), Tried: p.Tried})
	if err != nil {
		return fmt.Errorf("cahosted: %w", err)
	}
	if err := s.ops.write(filepath.Join(p.dir, pendingName), raw); err != nil {
		return fmt.Errorf("cahosted: %w", err)
	}
	return nil
}

// writeSlots replaces the tenant's slots.json with the keys cur and pend, which is the 1 write that decides which key is
// current and which is pending.
func (s *Store) writeSlots(tenant string, cur *Key, pend *PendingKey) error {
	var f slotsFile
	if cur != nil {
		f.Current = cur.ID
	}
	if pend != nil {
		f.Pending = pend.ID
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("cahosted: %w", err)
	}
	if err := s.ops.write(filepath.Join(s.tenantDir(tenant), slotsName), raw); err != nil {
		return fmt.Errorf("cahosted: %w", err)
	}
	return nil
}

// commit is [Store.writeSlots] and then the change of the store's memory and counts, so that the memory never runs ahead
// of the disk.
func (s *Store) commit(tenant string, st *tenantState, cur *Key, pend *PendingKey) error {
	if err := s.writeSlots(tenant, cur, pend); err != nil {
		return err
	}
	s.nCurrent += count(cur) - count(st.current)
	s.nPending += countPending(pend) - countPending(st.pending)
	st.current, st.pending = cur, pend
	if cur == nil && pend == nil {
		delete(s.tenants, tenant)
		s.destroy(s.tenantDir(tenant))
	} else {
		s.tenants[tenant] = st
	}
	return nil
}

func writeAnchor(ctx context.Context, path string, a policydoc.Anchor) error {
	return followerstore.New(path).WriteAnchor(ctx, a)
}
