// Package state is apply's file-backed state in the root-only state directory, and the lock that serializes the runs that read and change
// it. A file that is there and cannot be believed is damage ([ErrDamaged]) and never a default, since a lost floor or a lost record could
// widen access.
package state

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// ConfirmedName is the file of the state directory that holds the confirmed document while a change waits.
const ConfirmedName = "confirmed.json"

const (
	appliedName   = "applied.json"
	applyingName  = "applying.json"
	enrolmentName = "enrolment.json"
	floorName     = "floor.json"
	replacedName  = "replaced.json"
	markName      = "mark.json"
	accountsName  = "accounts.json"
	lockName      = "lock"
	recordsDir    = "records"
	recordSuffix  = ".json"

	// maxFile caps the largest file, applied.json. A file is read up to 1 byte past it, so that the decoder of its type
	// refuses a longer one by its own cap and memory stays bounded.
	maxFile = 8 << 20
)

// madeWithApplied are the files that the first document makes beside applied.json, which [Store.lost] holds to it.
var madeWithApplied = []string{floorName, replacedName, markName, accountsName}

var (
	// ErrDamaged is a file of the state directory that cannot be believed. Its text names the file and not its content.
	ErrDamaged = errors.New("state: a file of the state directory cannot be believed, so this run applies nothing")
	// ErrLocked is a second run that finds the state lock held. It does not wait for the first.
	ErrLocked      = errors.New("state: another tlmaccess-apply run holds the state lock")
	ErrNotEnrolled = errors.New("state: the host is not enrolled")
)

type Runner interface {
	WriteFile(path string, data []byte, mode os.FileMode) error
	Mkdir(path string, mode os.FileMode) error
	Remove(path string) error
	TryLock(path string) (unlock func() error, err error)
}

// Store is the state directory of 1 host.
//
// A Store is for 1 goroutine at a time.
type Store struct {
	dir      string
	run      Runner
	verifier sigdoc.Verifier
	fsys     fs.FS

	// locked is whether this process holds the run lock, and applied is the verified applied document that it read under the
	// lock. Keeping it is safe only because the lock holder is the only writer of state/, and the cache ends with the lock.
	locked  bool
	applied *appliedDoc

	// seen is what this store last read or wrote of follower.json, which [followerStore.Save] compares the file with by hash so
	// that an unchanged file is not decoded again.
	seen *followerSeen

	joins bool
}

// appliedDoc is the answer of [Store.AppliedCurrent], kept for the run: ok is false for a host that has applied none.
type appliedDoc struct {
	cur bundle.Current
	ok  bool
}

var (
	_ verify.State     = (*Store)(nil)
	_ report.MarkState = (*Store)(nil)
	_ revert.State     = (*Store)(nil)
)

// Open is the store of the state directory dir, an absolute and clean path that exists. verifier re-verifies applied.json and
// confirmed.json on every read.
func Open(dir string, run Runner, verifier sigdoc.Verifier) (*Store, error) {
	if why := rootowned.Unclean(dir); why != "" {
		return nil, fmt.Errorf("state: %s", why)
	}
	return &Store{dir: dir, run: run, verifier: verifier, fsys: regfile.FS(dir)}, nil
}

// Lock takes the state lock and does not wait: a run that finds it held gets [ErrLocked] and ends. The lock is a flock on
// a root-owned file of the directory, so it ends with the process, and unlock ends it sooner.
func (s *Store) Lock(ctx context.Context) (unlock func() error, err error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	release, err := s.run.TryLock(filepath.Join(s.dir, lockName))
	switch {
	case errors.Is(err, runner.ErrLocked):
		return nil, fmt.Errorf("%w: %w", ErrLocked, err)
	case err != nil:
		return nil, fmt.Errorf("state: lock: %w", err)
	}
	s.locked, s.applied = true, nil
	return func() error {
		s.locked, s.applied = false, nil
		return release()
	}, nil
}

func damaged(name string, err error) error { return fmt.Errorf("%w: %s: %w", ErrDamaged, name, err) }

// load is the bytes of the file name of the state directory, and false when there is none. Everything else that goes wrong
// with a file that is there is damage, a path that someone other than root could replace and a pipe in its place included.
func (s *Store) load(ctx context.Context, name string) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, fmt.Errorf("state: %w", err)
	}
	if why := rootowned.Problem(filepath.Join(s.dir, name)); why != "" {
		return nil, false, damaged(name, errors.New(why))
	}
	f, err := s.fsys.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, s.lost(ctx, name)
	}
	if err != nil {
		return nil, false, damaged(name, err)
	}
	b, err := regfile.Read(f, name, maxFile+1)
	if err != nil {
		return nil, false, damaged(name, err)
	}
	return b, true, nil
}

// lost is [ErrDamaged] when the file name is gone while the file that is made with it is there, and nil otherwise. The one
// exception is floor.json while applied.json holds the staged document, which a crash during a first document leaves and the
// next [Store.RecordApplied] writes again.
func (s *Store) lost(ctx context.Context, name string) error {
	var partner string
	switch {
	case name == appliedName:
		partner = floorName
	case slices.Contains(madeWithApplied, name):
		partner = appliedName
	default:
		return nil
	}
	there, err := s.exists(partner)
	if err != nil || !there {
		return err
	}
	if name == floorName {
		if recording, err := s.recordingStaged(ctx); err != nil || recording {
			return err
		}
	}
	return damaged(name, fmt.Errorf("the file is gone while %s is there", partner))
}

// recordingStaged is whether applied.json holds the staged document, a [Store.RecordApplied] of it that a crash may have
// cut short.
func (s *Store) recordingStaged(ctx context.Context) (bool, error) {
	a, staged, err := s.Staged(ctx)
	if err != nil || !staged {
		return false, err
	}
	doc, ok, err := s.Applied(ctx)
	return ok && doc.Hash() == a.Doc.Hash(), err
}

func (s *Store) exists(name string) (bool, error) {
	f, err := s.fsys.Open(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, damaged(name, err)
	}
	_ = f.Close()
	return true, nil
}

func read[T any](ctx context.Context, s *Store, name string, decode func([]byte) (T, error)) (T, bool, error) {
	var zero T
	b, ok, err := s.load(ctx, name)
	if err != nil || !ok {
		return zero, false, err
	}
	v, err := decode(b)
	if err != nil {
		return zero, false, damaged(name, err)
	}
	return v, true, nil
}

func (s *Store) put(ctx context.Context, name string, b []byte, err error) error {
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = s.run.WriteFile(filepath.Join(s.dir, name), b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("state: %s: %w", name, err)
	}
	return nil
}

// Applied is the grants document that the host runs, and false for a host that has applied none. It is verified again on
// every call, except while this store holds the run lock, when the document that the first call verified is kept until
// [Store.install] replaces it.
func (s *Store) Applied(ctx context.Context) (bundle.Parsed, bool, error) {
	cur, ok, err := s.AppliedCurrent(ctx)
	if err != nil || !ok {
		return bundle.Parsed{}, false, err
	}
	return *cur.Doc, true, nil
}

// AppliedCurrent is [Store.Applied] as the [bundle.Current] that the next chain check reads, with the owner version that
// applied.json keeps beside it. A file with no owner version, or one that its document could not have, is [ErrDamaged] and
// [verify.ErrOwnerVersion], so the host applies nothing until the file is made again.
func (s *Store) AppliedCurrent(ctx context.Context) (bundle.Current, bool, error) {
	if s.locked && s.applied != nil {
		return s.applied.cur, s.applied.ok, nil
	}
	cur, ok, err := read(ctx, s, appliedName, func(b []byte) (bundle.Current, error) { return verify.DecodeApplied(ctx, s.verifier, b) })
	if err == nil && s.locked {
		s.applied = &appliedDoc{cur, ok}
	}
	return cur, ok, err
}

// Enrolment is the anchor that the host enrolled with, or [ErrNotEnrolled]. After [Store.EnrolByPendingJoin], a host with no
// enrolment.json answers its pending join's instead.
func (s *Store) Enrolment(ctx context.Context) (verify.Enrolment, error) {
	e, ok, err := read(ctx, s, enrolmentName, verify.DecodeEnrolment)
	switch {
	case err != nil || ok:
		return e, err
	case s.joins:
		return s.joinEnrolment(ctx)
	}
	return e, ErrNotEnrolled
}

// HasEnrolment is whether the host holds enrolment.json, which is the commit point of an enrol and of a pending join.
func (s *Store) HasEnrolment(ctx context.Context) (bool, error) {
	_, ok, err := read(ctx, s, enrolmentName, verify.DecodeEnrolment)
	return ok, err
}

// DropEnrolment removes enrolment.json, which only a rolled-back host that joins afresh does.
func (s *Store) DropEnrolment(ctx context.Context) error { return s.remove(ctx, enrolmentName) }

func (s *Store) SetEnrolment(ctx context.Context, e verify.Enrolment) error {
	b, err := verify.EncodeEnrolment(e)
	return s.put(ctx, enrolmentName, b, err)
}

// floors is what the store knows of the floor. file is what floor.json holds, doc is the admin threshold of the applied
// document, and live, the larger of the 2, is the floor that a check applies.
type floors struct {
	file, doc, live int
	fresh           bool
}

func (s *Store) floors(ctx context.Context) (floors, error) {
	file, _, err := read(ctx, s, floorName, verify.DecodeFloor)
	if err != nil {
		return floors{}, err
	}
	doc, ok, err := s.Applied(ctx)
	if err != nil {
		return floors{}, err
	}
	f := floors{file: file, live: file, fresh: !ok}
	if ok {
		g, _ := doc.Grants()
		f.doc = int(g.AdminThreshold) //nolint:gosec // G115: the threshold is at most 15
		f.live = max(file, f.doc)
	}
	return f, nil
}

// ThresholdFloor is the admin threshold of the last document that applied forward, 0 for a host that has applied none. A
// quorum-signed lowering that applied forward lowered it, and a revert ([Store.Land]) and a new enrolment never do.
func (s *Store) ThresholdFloor(ctx context.Context) (int, error) {
	f, err := s.floors(ctx)
	return f.live, err
}

func (s *Store) Replaced(ctx context.Context) ([]string, error) {
	h, _, err := read(ctx, s, replacedName, verify.DecodeReplaced)
	return h, err
}

// RecordApplied makes doc, which the pipeline has published, the applied document, and step is what the chain check said to
// do besides. The caller holds the lock and calls it only after Publish returned, so that a crash before it never marks a
// revocation as live. A document armed for confirmation is recorded only after [Store.KeepConfirmed].
func (s *Store) RecordApplied(ctx context.Context, in verify.Signed, doc bundle.Parsed, step bundle.Step) error {
	applied, err := verify.EncodeApplied(in, doc, step)
	if err != nil {
		return err
	}
	g, _ := doc.Grants()
	var replaces []string
	if step.Replaces != "" {
		replaces = []string{step.Replaces}
	}
	return s.install(ctx, applied, g, replaces, true)
}

// install makes applied, the encoding of g, the applied document for both RecordApplied and [Store.Land], and the floor becomes g's
// threshold when forward is true, while a revert keeps the larger of the floor and g's threshold. The writes are ordered so a crash is
// harmless: replaced.json first, and floor.json before applied.json only when the running document keeps the floor as it was.
func (s *Store) install(ctx context.Context, applied []byte, g bundle.Grants, replaces []string, forward bool) error {
	defer func() { s.applied = nil }()
	fl, err := s.floors(ctx)
	if err != nil {
		return err
	}
	target := int(g.AdminThreshold) //nolint:gosec // G115: the threshold is at most 15
	if !forward {
		target = max(target, fl.live)
	}
	if fl.fresh {
		if err := s.makeInitial(ctx); err != nil {
			return err
		}
	}
	if err := s.addReplaced(ctx, replaces); err != nil {
		return err
	}
	needFloor := fl.fresh || target != fl.file
	floorFirst := !fl.fresh && max(target, fl.doc) == fl.live
	if needFloor && floorFirst {
		if err := s.putFloor(ctx, target); err != nil {
			return err
		}
	}
	if err := s.put(ctx, appliedName, applied, nil); err != nil {
		return err
	}
	if needFloor && !floorFirst {
		return s.putFloor(ctx, target)
	}
	return nil
}

// addReplaced lists hashes in replaced.json in 1 write, or does not write when it lists them all.
func (s *Store) addReplaced(ctx context.Context, hashes []string) error {
	if len(hashes) == 0 {
		return nil
	}
	replaced, err := s.Replaced(ctx)
	if err != nil {
		return err
	}
	all := slices.Clip(replaced)
	for _, h := range hashes {
		if !slices.Contains(all, h) {
			all = append(all, h)
		}
	}
	if len(all) == len(replaced) {
		return nil
	}
	b, err := verify.EncodeReplaced(all)
	return s.put(ctx, replacedName, b, err)
}

func (s *Store) putFloor(ctx context.Context, threshold int) error {
	b, err := verify.EncodeFloor(threshold)
	return s.put(ctx, floorName, b, err)
}

// makeInitial writes the rollback guard, the mark and the accounts record that a first document leaves empty, unless the host
// already has one.
func (s *Store) makeInitial(ctx context.Context) error {
	for _, f := range []struct {
		name   string
		encode func() ([]byte, error)
	}{
		{replacedName, func() ([]byte, error) { return verify.EncodeReplaced(nil) }},
		{markName, func() ([]byte, error) { return report.EncodeMark(report.Mark{}) }},
		{accountsName, func() ([]byte, error) { return accounts.EncodeRecord(accounts.Record{}) }},
	} {
		_, ok, err := s.load(ctx, f.name)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		b, err := f.encode()
		if err := s.put(ctx, f.name, b, err); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) remove(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if err := s.run.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("state: %s: %w", name, err)
	}
	return nil
}

// Accounts is what the host remembers of the accounts and memberships that it made, empty for a host that made none.
func (s *Store) Accounts(ctx context.Context) (accounts.Record, error) {
	r, _, err := read(ctx, s, accountsName, accounts.DecodeRecord)
	return r, err
}

func (s *Store) SetAccounts(ctx context.Context, r accounts.Record) error {
	b, err := accounts.EncodeRecord(r)
	return s.put(ctx, accountsName, b, err)
}
