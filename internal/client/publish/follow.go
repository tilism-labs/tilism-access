package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/hostjoin"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func fetcher(service *svc.Service, tenant string, read coordinator.Signer) policydoc.Fetch {
	return func(ctx context.Context, version uint64) (policydoc.Signed, bool, error) {
		entry, ok, err := coordinator.GetPolicy(ctx, service, tenant, read, version)
		if err != nil {
			return policydoc.Signed{}, false, fmt.Errorf("the coordination service could not be asked for policy version %d: %w", version, err)
		}
		return policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()}, ok, nil
	}
}

// signerChain is the chain that a gate brings its helper to before it signs anything on head. The follower keeps only the
// head, so each version that the helper crosses is fetched again, and [signer.FollowChain] links each one to head's hash
// before it acts on it.
func signerChain(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, head policydoc.Parsed, bases [][]signer.Entry) signer.Chain {
	return signer.Chain{
		Head: head.Doc().Version, HeadHash: head.Hash(), Bases: bases, Admit: signer.Admitting(ctx, v),
		At: func(version uint64) (signer.Entry, error) {
			s, ok, err := fetch(ctx, version)
			if err == nil && !ok {
				err = fmt.Errorf("the coordination service holds no policy version %d, which the signer has to cross", version)
			}
			return signer.Entry{Doc: s.Doc, Sigs: s.Sigs}, err
		},
	}
}

// followAdvice is err with what the owner does about a follow stop, and it is the 1 place that words one. A stop that carries
// the helper's first answer ([signer.HeldError]) names that version and hash and the helper's `forget-first-publish` with that
// hash, which alone clears that baseline. Any other fork has label's keys revoked and the device invited again, and any other
// err is returned as it is.
func followAdvice(err error, label string) error {
	var he *signer.HeldError
	if !errors.As(err, &he) {
		if errors.Is(err, signer.ErrOffChain) {
			return fmt.Errorf("%w. A rerun won't help. %s", err, revokeAdvice(label))
		}
		return err
	}
	answer := fmt.Sprintf("version %d (%s)", he.Held.Version, he.Held.Hash)
	forget := "the helper's forget-first-publish " + he.Held.Hash
	switch {
	case errors.Is(err, signer.ErrRecoveryNotOnChain):
		return fmt.Errorf("%w. The helper holds the recovery publish %s, which the chain does not hold. Run tilism init --recover again, which replaces it, or clear it with %s", err, answer, forget)
	case errors.Is(err, signer.ErrHelperAhead):
		return fmt.Errorf("%w. The helper's baseline is %s. If another device published it, run the command again, which follows it first. If the helper still answers so, it may hold a recovery publish that the chain does not hold, which %s clears before you run tilism init --recover again. If the helper refuses that forget and still answers %s, either the coordination service is behind and a later run clears it, or the helper was moved onto versions that no coordinator holds and this device needs a new key, so run the command again later before you make a new key", err, answer, forget, answer)
	case errors.Is(err, signer.ErrOffChain):
		return fmt.Errorf("%w. The helper's baseline is %s, which may be a recovery publish that the chain does not hold, and %s clears it. If the helper refuses that forget and still answers %s, a rerun won't help. %s", err, answer, forget, answer, revokeAdvice(label))
	}
	return err
}

const (
	RetryService      = "service"
	RetryCannotVerify = "cannot-verify"
)

// followRetry is the `retry` word of err, a refusal of the follow of a head, when it can clear with no act of the owner's.
// [RetryCannotVerify] is a signature that could not be checked to a verdict, and [RetryService] is a fault of the service. Every
// other err is not retryable, because only the owner clears it.
func followRetry(err error) (word string, retryable bool) {
	if errors.Is(err, sshsig.ErrCannotVerify) {
		return RetryCannotVerify, true
	}
	if errors.Is(err, policydoc.ErrExpired) || coordinator.Unauthenticated(err) {
		return "", false
	}
	var call *connect.Error
	if errors.As(err, &call) || slices.ContainsFunc(serviceFaults, func(fault error) bool { return errors.Is(err, fault) }) {
		return RetryService, true
	}
	return "", false
}

// serviceFaults are the refusals of a version or of its signatures that only a document that the service served makes, which
// [followRetry] reads as the service's.
var serviceFaults = []error{
	policydoc.ErrChain, policydoc.ErrQuorum, policydoc.ErrInvalid, policydoc.ErrNotNewer, policydoc.ErrScope,
	sshsig.ErrBadSignature, sshsig.ErrUntrustedKey, sshsig.ErrQuorum, sshsig.ErrFormat, sshsig.ErrSignatureCount,
}

func revokeAdvice(label string) string {
	return fmt.Sprintf("%s, since the signer of %s keeps the baseline that it took", rejoinAdvice(label), label)
}

func rejoinAdvice(label string) string {
	return fmt.Sprintf("Run tilism key revoke %s on another of your devices to remove this device's keys, and then a new device invite joins this device again with a new admin key", label)
}

// followHead brings the owner's follower to the newest head that the service serves, makes the keys of s follow it, and returns
// it with whether it has expired and the dual verifier that read it. A head below the version that s recorded, or at it with
// another document, is refused with [policydoc.ErrChain]. A lapsed head is returned only as the base of a renewal.
func (p Publisher) followHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer) (head policydoc.Parsed, v sigdoc.Verifier, expired bool, err error) {
	store := policyarchive.New(paths.Owner)
	if _, ok, err := store.Load(ctx); err != nil {
		return policydoc.Parsed{}, nil, false, err
	} else if !ok {
		if err := store.WriteAnchor(ctx, s.Anchor()); err != nil {
			return policydoc.Parsed{}, nil, false, err
		}
	}
	w, err := p.walkHead(ctx, paths, service, *s, read, store)
	if err != nil {
		return policydoc.Parsed{}, nil, false, err
	}
	if err := p.keepWalk(paths, s, w); err != nil {
		return policydoc.Parsed{}, nil, false, err
	}
	return w.head, w.v, w.expired, nil
}

// walk is a verified follow of the head, before the drops that it measured or the state that follows it are written.
type walk struct {
	head     policydoc.Parsed
	v        sigdoc.Verifier
	expired  bool
	recorded uint64
	from     *policydoc.Doc
}

// walkHead is the part of [Publisher.followHead] that reads the service. It writes nothing but store's record.
func (p Publisher) walkHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s keys.State, read coordinator.Signer, store policydoc.Store) (walk, error) {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return walk{}, err
	}
	recorded := newKeptFetch(fetcher(service, s.Tenant, read), s.Head.Version)
	head, expired, err := followRecord(ctx, v, recorded.get, store, p.Admin.Now())
	if err != nil {
		return walk{}, err
	}
	if err := checkNotBehind(*s.Head, head); err != nil {
		return walk{}, err
	}
	from, err := droppedFrom(ctx, recorded, *s.Head, head.Doc())
	if err != nil {
		return walk{}, err
	}
	return walk{head: head, v: v, expired: expired, recorded: s.Head.Version, from: from}, nil
}

// keepWalk writes what w verified after the follower's record: the keys that the head drops are owed, then s follows the head
// and is saved. Both steps are idempotent, so a run that stops between them repeats them safely.
func (p Publisher) keepWalk(paths localstate.Paths, s *keys.State, w walk) error {
	head := w.head.Doc()
	if w.from != nil {
		if err := recordDrops(paths.Owner, p.maxOwed(), *w.from, head); err != nil {
			return dropsUnrecorded(head.Version, w.recorded, err)
		}
	}
	if err := s.Follow(head, w.head.Bytes()); err != nil {
		return err
	}
	if err := keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s)); err != nil {
		return fmt.Errorf("the owner state could not follow version %d, so nothing was signed: %w", head.Version, err)
	}
	return nil
}

// ReadFollow is the follow of a command that only reads owner state and holds no lock while it reads the service.
// [Publisher.FollowToRead] walks a copy of the follower's record in memory, and [Publisher.KeepRead] writes it under the
// read's second hold.
type ReadFollow struct {
	walk
	record   policydoc.Saved
	held     uint64
	recorded bool
	verified []policydoc.Saved
}

func (f ReadFollow) Head() policydoc.Parsed { return f.head }

func (f ReadFollow) Verifier() sigdoc.Verifier { return f.v }

// FollowToRead is [Publisher.FollowHead] for a command that only reads owner state, run with no lock held. A lapsed head is
// [policydoc.ErrExpired].
func (p Publisher) FollowToRead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer) (ReadFollow, error) {
	f, err := p.followToRead(ctx, paths, service, s, read)
	switch {
	case err != nil:
		return ReadFollow{}, err
	case f.expired:
		return ReadFollow{}, errHeadExpired(f.head.Doc())
	}
	return f, nil
}

// followToRead is [Publisher.followHead] for a command that only reads owner state, run with no lock held, and it writes no
// file. A read that fails after its follow keeps nothing, by design: what is kept only ever raises the floors, so dropping it
// moves none down.
func (p Publisher) followToRead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer) (ReadFollow, error) {
	saved, ok, err := followerstore.New(filepath.Join(paths.Owner, localstate.FollowerFile)).Load(ctx)
	if err != nil {
		return ReadFollow{}, err
	}
	if !ok {
		saved = policydoc.Saved{Anchor: s.Anchor()}
	}
	walked := &recordingStore{memoryStore: memoryStore{saved: saved}}
	w, err := p.walkHead(ctx, paths, service, *s, read, walked)
	if err != nil {
		return ReadFollow{}, err
	}
	if err := s.Follow(w.head.Doc(), w.head.Bytes()); err != nil {
		return ReadFollow{}, err
	}
	return ReadFollow{walk: w, record: walked.saved, held: saved.Version, recorded: ok, verified: walked.saves}, nil
}

// recordingStore keeps each record that a read's follower saves, so that [Publisher.KeepRead] archives every version the read
// walked and not only the newest.
type recordingStore struct {
	memoryStore
	saves []policydoc.Saved
}

func (r *recordingStore) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	if err := r.memoryStore.Save(ctx, held, next); err != nil {
		return err
	}
	r.saves = append(r.saves, next)
	return nil
}

// KeepRead writes what f verified, in the order of [Publisher.followHead]: each version that the walk verified to the archive,
// then the follower's record, through the store's compare-and-save from the version that the walk read, and then
// [Publisher.keepWalk] of s. The caller holds the read's second hold ([keys.Snapshot.Keep]).
func (p Publisher) KeepRead(ctx context.Context, paths localstate.Paths, s *keys.State, f ReadFollow) error {
	store := policyarchive.New(paths.Owner)
	if !f.recorded {
		if err := store.WriteAnchor(ctx, f.record.Anchor); err != nil {
			return err
		}
	}
	if f.record.Version != f.held {
		for _, saved := range f.verified {
			if err := store.Archive(saved); err != nil {
				return err
			}
		}
		if err := store.Save(ctx, f.held, f.record); err != nil {
			return err
		}
	}
	return p.keepWalk(paths, s, f.walk)
}

// keptFetch is the fetch of a follow, which keeps the document that it served for the version that the state recorded, so
// that the drops are measured from it and not from a second answer of the service.
type keptFetch struct {
	fetch   policydoc.Fetch
	version uint64
	kept    *policydoc.Signed
}

func newKeptFetch(fetch policydoc.Fetch, version uint64) *keptFetch {
	return &keptFetch{fetch: fetch, version: version}
}

func (k *keptFetch) get(ctx context.Context, version uint64) (policydoc.Signed, bool, error) {
	s, ok, err := k.fetch(ctx, version)
	if err == nil && ok && version == k.version && k.kept == nil {
		k.kept = &s
	}
	return s, ok, err
}

func (k *keptFetch) recorded(ctx context.Context) (policydoc.Signed, bool, error) {
	if k.kept != nil {
		return *k.kept, true, nil
	}
	return k.fetch(ctx, k.version)
}

// droppedFrom is the policy that recorded names, and nil when head is no newer. It is held to the hash that the state recorded,
// so the service can't choose which keys are seen to go.
func droppedFrom(ctx context.Context, kept *keptFetch, recorded keys.Head, head policydoc.Doc) (*policydoc.Doc, error) {
	if head.Version <= recorded.Version {
		return nil, nil
	}
	signed, ok, err := kept.recorded(ctx)
	if err == nil && (!ok || policydoc.Hash(signed.Doc) != recorded.Hash) {
		err = fmt.Errorf("the coordination service does not serve the policy version %d that this device recorded", recorded.Version)
	}
	var from policydoc.Draft
	if err == nil {
		from, err = policydoc.ParseDraft(signed.Doc)
	}
	if err != nil {
		return nil, dropsUnrecorded(head.Version, recorded.Version, err)
	}
	doc := from.DraftDoc()
	return &doc, nil
}

func dropsUnrecorded(version, recorded uint64, err error) error {
	return fmt.Errorf("the keys that policy version %d drops from version %d could not be recorded by Tilism Access, so nothing was signed: %w", version, recorded, err)
}

// followRecord walks the follower whose record is store to the newest head that fetch serves, and returns it with whether it
// has expired. It is the 1 reading of an expired head, which it takes from [policydoc.Follower.Held]. The record must exist,
// with its anchor, which each caller writes first.
func followRecord(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, store policydoc.Store, now time.Time) (head policydoc.Parsed, expired bool, err error) {
	f, err := policydoc.NewFollower(ctx, v, fetch, store)
	if err != nil {
		return policydoc.Parsed{}, false, fmt.Errorf("your published policy can't be followed, so nothing was signed: %w", err)
	}
	for more := true; more; {
		if more, err = f.Advance(ctx, now); err != nil {
			return policydoc.Parsed{}, false, fmt.Errorf("your published policy can't be followed, so nothing was signed: %w", err)
		}
	}
	head, ok, err := f.Head(now)
	if expired = errors.Is(err, policydoc.ErrExpired); expired {
		head, ok = f.Held()
		err = nil
	}
	switch {
	case err != nil:
		return policydoc.Parsed{}, false, fmt.Errorf("your published policy can't be read, so nothing was signed: %w", err)
	case !ok:
		return policydoc.Parsed{}, false, errors.New("the follower holds no head policy after it advanced, so nothing was signed")
	}
	return head, expired, nil
}

// FollowHead is [Publisher.followHead] for a command that signs something other than a policy, such as `approve`. It
// returns a head that has not expired and the dual verifier that read it, and a lapsed head is [policydoc.ErrExpired].
func (p Publisher) FollowHead(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer) (policydoc.Parsed, sigdoc.Verifier, error) {
	head, v, expired, err := p.followHead(ctx, paths, service, s, read)
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	if expired {
		return policydoc.Parsed{}, nil, errHeadExpired(head.Doc())
	}
	return head, v, nil
}

// errHeadExpired is the refusal of a head that has lapsed, which only a republish renews.
func errHeadExpired(head policydoc.Doc) error {
	return fmt.Errorf("your published policy expired at %s. %s: %w", expiryOf(head), republishAdvice, policydoc.ErrExpired)
}

// ErrNoStoredHead is a device whose follower's record holds no head yet: the record is missing, or it holds only the anchor.
// It is not [ErrNoHead], which is an account that has published no policy at all.
var ErrNoStoredHead = errors.New("this device has not stored a verified policy yet")

// StoredHead is the head that this device last stored, for a reader that must not touch the network or the record. It verifies the saved head again with the keys saved beside it. A head that has ended is
// [policydoc.ErrExpired], a damaged record [followerstore.ErrDamaged], and a record with no head [ErrNoStoredHead].
func (p Publisher) StoredHead(ctx context.Context, paths localstate.Paths) (policydoc.Parsed, error) {
	path := filepath.Join(paths.Owner, localstate.FollowerFile)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return policydoc.Parsed{}, ErrNoStoredHead
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	return storedHead(ctx, v, path, p.Admin.Now())
}

// StoredAccountCheck is the account check of the head that this device last stored, which `tilism host install-command`
// gives the server as --expect-account, read without the network, the owner lock or the read key. A later head with other
// admin keys or another threshold has another check, so the owner copies a new command.
func (p Publisher) StoredAccountCheck(ctx context.Context, paths localstate.Paths) (string, error) {
	head, err := p.StoredHead(ctx, paths)
	if err != nil {
		return "", err
	}
	return hostjoin.AccountCheck(head.Doc())
}

func storedHead(ctx context.Context, v sigdoc.Verifier, path string, now time.Time) (policydoc.Parsed, error) {
	noNetwork := func(context.Context, uint64) (policydoc.Signed, bool, error) {
		return policydoc.Signed{}, false, errors.New("reading the stored head asks the service for nothing")
	}
	f, err := policydoc.NewFollower(ctx, v, noNetwork, followerstore.New(path))
	if err != nil {
		return policydoc.Parsed{}, fmt.Errorf("the stored head policy can't be read: %w", err)
	}
	head, ok, err := f.Head(now)
	switch {
	case err != nil:
		return policydoc.Parsed{}, fmt.Errorf("the stored head policy can't be used: %w", err)
	case !ok:
		return policydoc.Parsed{}, ErrNoStoredHead
	}
	return head, nil
}

// ErrStateOffTheStoredHead is a stored head that the owner state does not follow, which `tilism login` brings together.
var ErrStateOffTheStoredHead = errors.New("this device's stored policy is not the one that its owner state follows, so it can't tell what to sign. Run tilism login")

// StateHead is the head that this device may sign for without the network: [Publisher.StoredHead], held to being the head that
// s records, by version and hash. Any mismatch, or a state that records no head, is [ErrStateOffTheStoredHead], so that no
// signer acts on a head that the state has passed.
func (p Publisher) StateHead(ctx context.Context, paths localstate.Paths, s keys.State) (policydoc.Parsed, error) {
	head, err := p.StoredHead(ctx, paths)
	switch {
	case err != nil:
		return policydoc.Parsed{}, err
	case s.Head == nil, s.Head.Version != head.Doc().Version, s.Head.Hash != head.Hash():
		return policydoc.Parsed{}, ErrStateOffTheStoredHead
	}
	return head, nil
}

// storeOwnHead makes the pair that this device just published the head in the follower's record, only through
// [policydoc.Follower.Advance], so nothing here takes a head on this device's word. The caller holds the owner lock and has
// saved s.
func (p Publisher) storeOwnHead(ctx context.Context, paths localstate.Paths, s keys.State, pair policydoc.Signed) error {
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return err
	}
	store := policyarchive.New(paths.Owner)
	held := map[uint64]policydoc.Signed{s.Head.Version: pair}
	switch saved, ok, err := store.Load(ctx); {
	case err != nil:
		return err
	case !ok:
		if err := store.WriteAnchor(ctx, s.Anchor()); err != nil {
			return err
		}
	case saved.Version != 0:
		held[saved.Version] = saved.Signed
	}
	f, err := advanceOver(ctx, v, store, held, p.Admin.Now())
	if err != nil {
		return err
	}
	head, ok := f.Held()
	switch {
	case !ok:
		return fmt.Errorf("the record holds no policy after it advanced: %w", policydoc.ErrChain)
	case head.Doc().Version != s.Head.Version || head.Hash() != s.Head.Hash:
		return fmt.Errorf("the record holds version %d, and the published policy is version %d, which it can't reach without the service: %w", head.Doc().Version, s.Head.Version, policydoc.ErrChain)
	}
	return nil
}

// advanceOver makes a follower over store, whose record holds the anchor, and walks it through the documents of held alone, so
// that it asks no service and a version that held lacks ends the walk.
func advanceOver(ctx context.Context, v sigdoc.Verifier, store policydoc.Store, held map[uint64]policydoc.Signed, now time.Time) (*policydoc.Follower, error) {
	ownOnly := func(_ context.Context, version uint64) (policydoc.Signed, bool, error) {
		signed, ok := held[version]
		return signed, ok, nil
	}
	f, err := policydoc.NewFollower(ctx, v, ownOnly, store)
	if err != nil {
		return nil, err
	}
	if _, err := f.Advance(ctx, now); err != nil {
		return nil, err
	}
	return f, nil
}

// checkNotBehind refuses with [policydoc.ErrChain] a followed head that this device has passed: one below the version that
// recorded holds, or at that version with another hash.
func checkNotBehind(recorded keys.Head, followed policydoc.Parsed) error {
	switch version := followed.Doc().Version; {
	case version < recorded.Version:
		return fmt.Errorf("the coordination service serves version %d as its head, and this device recorded version %d, so nothing was signed: %w", version, recorded.Version, policydoc.ErrChain)
	case version == recorded.Version && followed.Hash() != recorded.Hash:
		return fmt.Errorf("the coordination service serves another document as version %d than the one that this device recorded, so nothing was signed: %w", version, policydoc.ErrChain)
	}
	return nil
}
