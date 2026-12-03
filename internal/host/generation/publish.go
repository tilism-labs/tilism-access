package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	tlnames "github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// reloadMarker is a file of the Store's directory that says sshd has not been told about the live generation yet.
const reloadMarker = "reload-needed"

var ErrBadPublisher = errors.New("generation: not a publisher that can check a generation")

// ErrForeignDropIn is a file or a link at the drop-in path that is not tilism's link into the store, which Withdraw leaves
// where it is.
var ErrForeignDropIn = errors.New("generation: the drop-in path holds something that is not Tilism Access's link")

var (
	// ErrPublished wraps a failure of Publish that came after its swap: the generation is live and a later step, such as
	// the reload, failed. The caller treats the generation as live, with danger.
	ErrPublished = errors.New("generation: the generation is live, and a step after its swap failed")
	// ErrSwapUnknown wraps a failure of the swap after which the live link cannot be read, so whether the generation went
	// live cannot be told. The caller leaves what it staged for the next run.
	ErrSwapUnknown = errors.New("generation: whether the swap made the generation live cannot be told")
)

// Publisher makes a rendered generation live: it checks the generation, swaps it in and has sshd reload. It is the one way
// that a generation goes live, and every call needs the state lock.
type Publisher struct {
	store    *Store
	run      Runner
	reload   func(context.Context) error
	sshd     sshdconf.Reader
	widening bool
}

// PublishWidening is Publish of a generation that gives access the live one does not, which the lockout checks may refuse
// on the candidate config after `sshd -t`. A narrowing, a revert, revocation records and Heal use Publish, because a
// refusal must never keep them from landing.
func (p *Publisher) PublishWidening(ctx context.Context, name, doc string, in render.Input) ([]string, error) {
	w := *p
	w.widening = true
	return w.Publish(ctx, name, doc, in)
}

// NewPublisher's files must implement fs.ReadLinkFS, as regfile.FS does, or Withdraw reads tilism's link as foreign and
// refuses it. The store's path must be clean, absolute and 1 word of an sshd option with no glob or `%` character, since
// it is written into the config that `sshd -t` reads.
func NewPublisher(store *Store, run Runner, reload func(context.Context) error, files fs.FS, profile platform.Profile) (*Publisher, error) {
	switch {
	case store == nil || run == nil || reload == nil || files == nil:
		return nil, fmt.Errorf("%w: a store, a runner, a reload and the host's files are needed", ErrBadPublisher)
	case !sshdconf.Word(store.dir):
		return nil, fmt.Errorf("%w: the store's path is not 1 plain word", ErrBadPublisher)
	case rootowned.Unclean(profile.SSHDConfig) != "" || rootowned.Unclean(profile.DropIn) != "":
		return nil, fmt.Errorf("%w: the profile has no clean path for the sshd_config and the drop-in", ErrBadPublisher)
	}
	return &Publisher{store: store, run: run, reload: reload, sshd: sshdconf.Reader{FS: files, Main: profile.SSHDConfig, DropIn: profile.DropIn}}, nil
}

// Publish renders in as the generation name, checks it, swaps it in and has sshd reload. An error after the swap wraps [ErrPublished], one whose swap cannot be told wraps [ErrSwapUnknown], and any other error leaves the old
// generation live. Publish sets in.Live to the Store's own link, so the files that `sshd -t` checks are the files that go live.
func (p *Publisher) Publish(ctx context.Context, name, doc string, in render.Input) ([]string, error) {
	in.Live = filepath.Join(p.store.dir, liveLink)
	out, err := render.Render(in)
	if err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	files := make(Files, len(out.Files))
	for path, f := range out.Files {
		files[path] = File{Data: f.Data, Mode: f.Mode}
	}
	logins := lockout.Logins(in.Grants, out)
	guard := lockout.Checker{Run: p.run, Config: p.sshd}
	c := &checker{run: p.run, store: p.store, out: out, live: in.Live, sshd: p.sshd, widening: p.widening}
	c.lockout = func(ctx context.Context, config string, dropIn []byte) ([]string, error) {
		if p.widening {
			return guard.Check(ctx, config, dropIn, logins)
		}
		return guard.Revocations(ctx, config, dropIn, logins), nil
	}
	check := func(dir string) error { return c.check(ctx, dir) }
	if err := p.store.Install(name, Rendered{Document: doc, Expired: out.Expired}, in.Revoked.Things(), files, check); err != nil {
		return nil, err
	}
	dangers := slices.Clone(out.Dangers)
	if c.skipped != "" {
		dangers = append(dangers, c.skipped)
	}
	dangers = append(dangers, c.dangers...)
	if err := p.store.markReload(); err != nil {
		return nil, err
	}
	if err := p.store.at("marked"); err != nil {
		return nil, err
	}
	if err := p.store.swap(name); err != nil {
		return nil, swapFailed(p.store, name, err)
	}
	danger, err := p.FinishReload(ctx)
	if danger != "" {
		dangers = append(dangers, danger)
	}
	if err != nil {
		return dangers, fmt.Errorf("%w: %w", ErrPublished, err)
	}
	return dangers, nil
}

// swapFailed returns [ErrPublished] when the live link names name, [ErrSwapUnknown] when it cannot be read, and err as it
// is when the old generation is still live.
func swapFailed(s *Store, name string, err error) error {
	switch live, lerr := s.Live(); {
	case lerr != nil:
		return fmt.Errorf("%w: %w", ErrSwapUnknown, errors.Join(err, lerr))
	case live == name:
		return fmt.Errorf("%w: %w", ErrPublished, err)
	}
	return err
}

// Withdraw takes tilism's drop-in link out of sshd's configuration and has sshd reload, the undo of a first document that
// the login probe refuses. Anything else at that path is refused with ErrForeignDropIn before anything changes, and an
// unreadable link with an error that wraps the read's cause. The reload marker is made before the link goes, so a crash or
// a failed reload leaves it for FinishReload.
func (p *Publisher) Withdraw(ctx context.Context) (danger string, err error) {
	linked, err := p.ownDropIn()
	if err != nil {
		return "", err
	}
	return p.unlink(ctx, linked)
}

// unlink makes the reload marker before it removes the link, so that a crash or a failed reload leaves it for the next
// run's FinishReload.
func (p *Publisher) unlink(ctx context.Context, linked bool) (danger string, err error) {
	if err := p.store.markReload(); err != nil {
		return "", err
	}
	if linked {
		if err := p.run.Remove(p.sshd.DropIn); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("generation: withdraw the drop-in: %w", err)
		}
	}
	return p.FinishReload(ctx)
}

// Link makes tilism's drop-in link and has sshd reload, only while a generation is live, since a link made before the swap
// would name nothing and sshd refuses to start on that. A store with no live generation is ErrNoneLive, and anything else
// at the path is refused with ErrForeignDropIn. The reload marker is made before the link, so a crash or a failed reload
// leaves it for FinishReload.
func (p *Publisher) Link(ctx context.Context) (danger string, err error) {
	switch linked, err := p.ownDropIn(); {
	case err != nil:
		return "", err
	case linked:
		return p.FinishReload(ctx)
	}
	switch live, err := p.store.Live(); {
	case err != nil:
		return "", err
	case live == "":
		return "", fmt.Errorf("%w: the drop-in is linked once a generation is", ErrNoneLive)
	}
	if err := p.store.markReload(); err != nil {
		return "", err
	}
	if err := p.run.Symlink(p.ownLink(), p.sshd.DropIn); err != nil {
		return "", fmt.Errorf("generation: link the drop-in: %w", err)
	}
	if err := p.store.at("linked"); err != nil {
		return "", err
	}
	return p.FinishReload(ctx)
}

func (p *Publisher) ownLink() string { return filepath.Join(p.store.dir, liveLink, render.DropInFile) }

// ownDropIn is false with no error when nothing is at the drop-in path, ErrForeignDropIn for anything that is not tilism's
// link, and the read's own error when it could not tell.
func (p *Publisher) ownDropIn() (bool, error) {
	own := p.ownLink()
	target, err := fs.ReadLink(p.sshd.FS, strings.TrimPrefix(p.sshd.DropIn, "/"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, fs.ErrInvalid):
		return false, fmt.Errorf("generation: read the drop-in link %s: %w", canon.Quote([]byte(p.sshd.DropIn)), err)
	case target != own:
		return false, fmt.Errorf("%w: %s is not a link to %s", ErrForeignDropIn, canon.Quote([]byte(p.sshd.DropIn)), canon.Quote([]byte(own)))
	}
	return true, nil
}

// DangerNotReloaded begins each danger line that says a reload of sshd waits, so that a caller whose reload lands later
// can take those lines back.
const DangerNotReloaded = "sshd was not reloaded"

// FinishReload has sshd read its configuration when a marker says it has not, and removes the marker; a run calls it first.
// The reload follows a plain `sshd -t` of the live configuration, since a skipped check or a changed config could leave
// sshd a config it refuses and end the listener. A refusal is not an error: it returns the danger line, reloads nothing and
// keeps the marker.
func (p *Publisher) FinishReload(ctx context.Context) (danger string, err error) {
	pending, err := p.store.ReloadPending()
	if err != nil || !pending {
		return "", err
	}
	if out, err := combined(ctx, p.run, "sshd", "-t"); err != nil {
		return DangerNotReloaded + ", since the live configuration fails sshd -t, and the reload waits for the next run: " + tlnames.Plain(sshdFailure(out, err).Error(), maxReason), nil
	}
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	if err := p.reload(ctx); err != nil {
		return "", fmt.Errorf("generation: reload sshd: %w", err)
	}
	return "", p.store.clearReload()
}

// Heal checks the live generation and, when it is damaged, publishes a new generation named name from what applied returns, never
// from the damaged tree. A failed re-render leaves the damaged generation live, and a tree that cannot be judged returns
// ErrUnsafe with nothing published.
func (p *Publisher) Heal(ctx context.Context, name string, applied func() (doc string, in render.Input, ok bool, err error)) (string, error) {
	err := p.store.Integrity()
	if err == nil || !errors.Is(err, ErrDamaged) {
		return "", err
	}
	doc, in, ok, aerr := applied()
	switch {
	case aerr != nil:
		return err.Error(), aerr
	case !ok:
		return p.unapplied(ctx, err)
	}
	_, perr := p.Publish(ctx, name, doc, in)
	return err.Error(), perr
}

// unapplied returns the damage so that the status shows it, unless no generation is live and nothing is linked. A tilism
// link that names no live generation would make sshd exit at its next restart, so it is removed and sshd reloaded, and
// anything else at the drop-in path is left.
func (p *Publisher) unapplied(ctx context.Context, damage error) (string, error) {
	none := errors.Is(damage, ErrNoneLive)
	if !none && !errors.Is(damage, ErrBrokenLink) {
		return damage.Error(), nil
	}
	linked, err := p.ownDropIn()
	switch {
	case err != nil && !errors.Is(err, ErrForeignDropIn):
		return damage.Error() + ", and Tilism Access's drop-in link cannot be read: " + err.Error(), nil
	case !linked && none:
		return "", nil
	case !linked:
		return damage.Error(), nil
	}
	line := damage.Error() + ", so Tilism Access's drop-in link, which names no generation, is removed"
	danger, err := p.unlink(ctx, true)
	if danger != "" {
		line += ": " + danger
	}
	return line, err
}

func (p *Publisher) LiveRevoked() bundle.RevokedSet { return p.store.LiveRevoked() }

func (s *Store) ReloadPending() (bool, error) {
	r, err := s.openRoot()
	if err != nil {
		return false, err
	}
	defer func() { _ = r.Close() }()
	if _, err := r.Lstat(reloadMarker); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("generation: %w", err)
	}
	return true, nil
}

func (s *Store) markReload() error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	h, err := r.OpenFile(reloadMarker, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	err = h.Sync()
	if cerr := h.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(r, ".")
	}
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}

func (s *Store) clearReload() error {
	r, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := r.Remove(reloadMarker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, "."); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}
