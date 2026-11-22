// Package revert is the dead-man switch of an apply that waits for the owner to confirm it. A revert renders the confirmed
// document again with the revocations the host holds now, and never swaps back to an older generation, whose KRL lacks every
// revocation applied since.
package revert

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"iter"
	"os"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var (
	// ErrWindow is a confirm window that is negative, under 1 second but not 0, or over maxWindow.
	ErrWindow = errors.New("revert: the confirm window is negative, under 1 second or over 1 hour")
	// ErrExpired is an Arm over a change whose deadline has passed. Arming again would give it a fresh deadline without
	// the revert that is due, so the caller reverts first.
	ErrExpired = errors.New("revert: the change that waits is past its deadline and must be reverted first")
	// ErrNoConfirmed is an Arm with no confirmed document to go back to, so the first document of a host cannot wait for a
	// confirmation.
	ErrNoConfirmed = errors.New("revert: there is no confirmed document to go back to")
	ErrBadGuard    = errors.New("revert: not a guard that can revert")
)

const (
	execTimeout = 30 * time.Second
	// maxWindow is the longest confirm window. A document that narrows waits for the whole window (apply's
	// ErrConfirmWaits), so it is also the longest that a narrowing is held off.
	maxWindow = time.Hour
	watchdog  = "tlmaccess-apply"
)

type Runner interface {
	Combined(runner.Cmd) ([]byte, error)
	Start(runner.Cmd) (runner.Proc, error)
	WriteFile(path string, data []byte, mode os.FileMode) error
	Remove(path string) error
}

type State interface {
	// Confirmed is the grants document that hash names, which Arm recorded as the last confirmed one. It is an error when the
	// document that the state keeps is not the one the hash names.
	Confirmed(ctx context.Context, hash string) (bundle.Grants, error)
	Records(ctx context.Context) iter.Seq2[bundle.Stored, error]
	ThresholdFloor(ctx context.Context) (int, error)
	// Land makes the document that hash names the applied one again and records reverted with the rollback guard before it
	// returns, so the chain check refuses each when sync sends it again. Revert removes its record only after Land returns,
	// because the record is the one other place that holds the hashes.
	Land(ctx context.Context, hash string, reverted []string) error
}

// Facts returns what a render reads besides the grants document and the revocations, for document g. Now must be the time high-water mark that report.AdvanceMark returned, never the wall
// clock, since a clock that was set back would render delegations that the mark has seen lapse.
type Facts func(ctx context.Context, g bundle.Grants) (render.Input, error)

type Guard struct {
	dir   string
	run   Runner
	plat  platform.Platform
	pub   *generation.Publisher
	state State
	facts Facts
}

// New returns a Guard that keeps its record in dir, an absolute, clean path. facts must be the ones the pipeline renders
// every apply with, so that a revert renders the confirmed document as an apply of it would.
func New(dir string, run Runner, plat platform.Platform, pub *generation.Publisher, state State, facts Facts) (*Guard, error) {
	switch {
	case run == nil || plat == nil || pub == nil || state == nil || facts == nil:
		return nil, fmt.Errorf("%w: a runner, a platform, a publisher, a state and the facts of a render are needed", ErrBadGuard)
	case rootowned.Unclean(dir) != "":
		return nil, fmt.Errorf("%w: %s", ErrBadGuard, rootowned.Unclean(dir))
	}
	return &Guard{dir: dir, run: run, plat: plat, pub: pub, state: state, facts: facts}, nil
}

// Arm records a change before it goes live and arms the timer that reverts it at now plus within, and a join keeps the later
// deadline. It refuses a window over an hour or under a second with ErrWindow, and a held change past its deadline with
// ErrExpired. When it fails, the caller does not apply the change.
func (g *Guard) Arm(ctx context.Context, now time.Time, within time.Duration, applied, unconfirmed string) (Record, error) {
	old, held, err := g.Read(ctx)
	if err != nil {
		return Record{}, err
	}
	confirmed := applied
	if held {
		confirmed = old.Confirmed
	}
	waiting := slices.Clip(old.Unconfirmed) // the append below never writes into old's array
	switch {
	case within < 0 || (within > 0 && within < time.Second) || within > maxWindow:
		return Record{}, fmt.Errorf("%w: %v", ErrWindow, within)
	case held && old.Expired(now):
		return Record{}, ErrExpired
	case !names.ValidPreviousHash(confirmed):
		return Record{}, ErrNoConfirmed
	case !names.ValidPreviousHash(unconfirmed):
		return Record{}, fmt.Errorf("revert: the document to arm is not named by a document hash: %q", unconfirmed)
	}
	deadline := now.Add(within).Unix()
	rec := Record{Confirmed: confirmed, Deadline: deadline, ID: rand.Text(), Unconfirmed: append(waiting, unconfirmed), Window: deadline - now.Unix()}
	keep := held && old.Deadline >= deadline
	switch {
	case keep:
		rec.Deadline, rec.ID, rec.Window = old.Deadline, old.ID, old.Window
	case held:
		rec.Before = old.armed()
	}
	if err := g.write(rec); err != nil {
		return Record{}, err
	}
	if within > 0 && !keep {
		if err := g.startTimer(ctx, rec.ID, within); err != nil {
			if held {
				err = errors.Join(err, g.write(old))
			} else {
				err = errors.Join(err, g.drop())
			}
			return Record{}, err
		}
	}
	return rec, nil
}

// Disarm takes back the Arm of hash, a document that never went live, removing it only when it is the last document the
// record names, and the record when none is left. held is whether a record is left, and the caller removes confirmed.json
// only when none is.
func (g *Guard) Disarm(ctx context.Context, hash string) (held bool, err error) {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || rec.Unconfirmed[len(rec.Unconfirmed)-1] != hash {
		return held, err
	}
	if len(rec.Unconfirmed) == 1 {
		return false, g.drop()
	}
	rec.Unconfirmed = rec.Unconfirmed[:len(rec.Unconfirmed)-1]
	if rec.Before != (Armed{}) {
		rec.Deadline, rec.ID, rec.Window, rec.Before = rec.Before.Deadline, rec.Before.ID, rec.Before.Window, Armed{}
	}
	return true, g.write(rec)
}

// startTimer arms the platform's timer, or starts the watchdog where it has none. The watchdog gets no context, since it
// must outlive this run, and must never exit before its deadline on finding a record with another ID, because Disarm relies
// on it still being armed.
func (g *Guard) startTimer(ctx context.Context, id string, within time.Duration) error {
	if a, ok := g.plat.RevertTimer(id, within); ok {
		ctx, cancel := context.WithTimeout(ctx, execTimeout)
		defer cancel()
		if out, err := g.run.Combined(runner.Cmd{Ctx: ctx, Name: a.Name, Args: a.Args}); err != nil {
			return fmt.Errorf("revert: arm the timer: %w: %s", err, canon.Quote(out))
		}
		return nil
	}
	p, err := g.run.Start(runner.Cmd{Name: watchdog, Args: []string{"watchdog", "-id", id}, Setsid: true})
	if err != nil {
		return fmt.Errorf("revert: start the watchdog: %w", err)
	}
	if err := p.Release(); err != nil {
		return fmt.Errorf("revert: let the watchdog outlive this run: %w", err)
	}
	return nil
}

// Result is what a revert did. Unconfirmed is the hash of every document that the revert replaced, oldest first, already recorded by [State.Land] with the
// rollback guard, and nil unless Reverted.
type Result struct {
	Reverted    bool
	Unconfirmed []string
	Dangers     []string
}

// RevertIfExpired reverts the change that waits when the record says it is expired at now, which includes the clock having
// been set back past the time the change was armed.
func (g *Guard) RevertIfExpired(ctx context.Context, now time.Time) (Result, error) {
	rec, held, err := g.Read(ctx)
	if err != nil || !held || !rec.Expired(now) {
		return Result{}, err
	}
	return g.revert(ctx, rec)
}

// Revert reverts the change that waits, whatever its deadline, judging revocations under the confirmed document alone with
// its threshold raised to the host's floor, so it agrees with every later render. A failure before the swap publishes
// nothing and leaves the record for the next run.
func (g *Guard) Revert(ctx context.Context) (Result, error) {
	rec, held, err := g.Read(ctx)
	if err != nil || !held {
		return Result{}, err
	}
	return g.revert(ctx, rec)
}

// revert renders, publishes, makes the document the applied one and removes the record, in that order, so a crash or a
// failure of any step but the publish after its swap leaves the record for the next run. Records that cannot be read
// stop it before anything is published, because rendering without them would undo revocations.
func (g *Guard) revert(ctx context.Context, rec Record) (Result, error) {
	doc, err := g.state.Confirmed(ctx, rec.Confirmed)
	if err != nil {
		return Result{}, fmt.Errorf("revert: the confirmed document: %w", err)
	}
	in, err := g.facts(ctx, doc)
	if err != nil {
		return Result{}, fmt.Errorf("revert: the facts to render the confirmed document: %w", err)
	}
	in.Grants = doc
	if in.Revoked, err = verify.Revocations(ctx, g.state, doc, in.Now); err != nil {
		return Result{}, fmt.Errorf("revert: %w", err)
	}
	// A name of its own for each try, so that one that failed after its generation was named never blocks the next.
	name := "revert-" + rec.ID + "-" + rand.Text()
	dangers, err := g.pub.Publish(ctx, name, rec.Confirmed, in)
	switch {
	case errors.Is(err, generation.ErrPublished):
		dangers = append(dangers, err.Error())
	case err != nil:
		return Result{}, fmt.Errorf("revert: %w", err)
	}
	if err := g.state.Land(ctx, rec.Confirmed, rec.Unconfirmed); err != nil {
		return Result{}, fmt.Errorf("revert: record the confirmed document as applied: %w", err)
	}
	if err := g.drop(); err != nil {
		return Result{}, err
	}
	return Result{Reverted: true, Unconfirmed: rec.Unconfirmed, Dangers: dangers}, nil
}
