package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/tilism-labs/tilism-access/internal/client/agentdir"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// EndReport is what a run of `tilism state end-account` did. Removed, Kept and Failed are absolute paths: the directories it
// deleted, the ones it keeps because they hold another account's state or one that can't be read, and the ones a rerun takes
// up.
type EndReport struct {
	Ended       bool
	Removed     []string
	Kept        []string
	Failed      []string
	AgentJoined bool
}

// EndAccount ends the account whose owner state this device holds. It takes the mode lock, the owner lock and the lock of the login
// certificate without a wait, so a held one is [localstate.ErrBusy] before anything is read, and an owner state of another tenant is
// a [UsageError] before anything changes. The report is nil only beside those errors, and every other failure names its path in
// Failed while the run goes on.
func (p Publisher) EndAccount(ctx context.Context, tenant string) (*EndReport, error) {
	hold, err := p.Admin.HoldToEnd()
	if err != nil {
		return nil, err
	}
	defer func() { _ = hold.Release() }()
	r := endRun{p: p, hold: hold}
	if err := r.end(ctx, tenant); err != nil {
		return nil, err
	}
	r.report.AgentJoined = agentJoined(hold.Paths.Agent)
	return &r.report, errors.Join(r.errs...)
}

type endRun struct {
	p      Publisher
	hold   *keys.EndHold
	report EndReport
	errs   []error
}

// fail records that path could not be removed, for err. A lock held on path is a failure of this run and not its exit 75,
// which says that nothing was done, so err loses [localstate.ErrBusy]'s identity.
func (r *endRun) fail(path string, err error) {
	r.report.Failed = append(r.report.Failed, path)
	if errors.Is(err, localstate.ErrBusy) {
		err = errors.New(err.Error())
	}
	r.errs = append(r.errs, err)
}

// end returns only the refusal of the tenant check, which changes nothing and is the run's whole answer. Every other failure
// is in the report.
func (r *endRun) end(ctx context.Context, tenant string) error {
	owner := r.hold.Paths.Owner
	present, err := localstate.OwnerStatePresent(owner)
	if err == nil && present {
		err = confirmEnd(owner, tenant)
	}
	if err == nil {
		var leftovers []string
		if leftovers, err = localstate.EndedNames(owner); err == nil {
			r.endAll(ctx, present, leftovers)
			return nil
		}
	}
	if usage := (*UsageError)(nil); errors.As(err, &usage) {
		return err
	}
	r.fail(owner, err)
	return nil
}

func confirmEnd(owner, tenant string) error {
	s, err := keys.Load(owner)
	switch {
	case err != nil:
		return err
	case s.Tenant != tenant:
		return &UsageError{errors.New("this device's owner state is of another tenant than --confirm-tenant names, so nothing was changed. Run tilism status --json to see its account")}
	}
	if err := localstate.CheckPrivateDir(owner); err != nil {
		return fmt.Errorf("only an owner state directory of yours that no one else can reach is ended by Tilism Access, and %w, so nothing was changed", err)
	}
	return nil
}

type endedDir struct {
	path string
	held *localstate.RetiredLock
}

func (r *endRun) endAll(ctx context.Context, present bool, leftovers []string) {
	dirs := make([]endedDir, 0, len(leftovers)+1)
	for _, dir := range leftovers {
		dirs = append(dirs, endedDir{path: dir})
	}
	r.report.Ended = !present
	if present {
		ended, held, err := r.hold.EndOwner(r.p.Admin.Now())
		r.report.Ended = ended != ""
		switch {
		case err != nil && ended == "":
			r.fail(r.hold.Paths.Owner, err)
		case err != nil:
			r.fail(ended, err)
		default:
			dirs = append(dirs, endedDir{path: ended, held: held})
		}
	}
	if r.report.Ended && (present || len(leftovers) > 0) {
		if err := r.hold.RemoveOwnerMode(); err != nil {
			r.fail(r.hold.Paths.Mode, err)
		}
	}
	r.endDirs(ctx, dirs)
}

type openEnded struct {
	path  string
	held  *localstate.RetiredLock
	state keys.State
	holds bool
}

// endDirs judges each directory beside the owner state directory once, against the accounts of all the ended states, so that
// no directory is both kept and removed. An ended directory stays in Failed when a directory beside could not be removed,
// because its state names that directory's account to the rerun.
func (r *endRun) endDirs(ctx context.Context, dirs []endedDir) {
	var opened []openEnded
	defer func() {
		for _, o := range opened {
			_ = o.held.Release()
		}
	}()
	var accts []keys.Account
	for _, d := range dirs {
		if o, ok := r.open(d); ok {
			opened = append(opened, o)
			if o.holds {
				accts = append(accts, o.state.Account())
			}
		}
	}
	err := r.endBeside(ctx, accts)
	for _, o := range opened {
		if err != nil && o.holds {
			r.fail(o.path, err)
			continue
		}
		r.remove(ctx, o.held, o.path, o.state)
	}
}

// open takes the locks of the ended directory d and reads the state that it holds. It reports false for a d that no longer
// exists, and for one that could not be locked or read, which is then in Failed.
func (r *endRun) open(d endedDir) (openEnded, bool) {
	held := d.held
	if held == nil {
		var err error
		if held, err = r.lockBeside(d.path); err != nil || held == nil {
			if err != nil {
				r.fail(d.path, err)
			}
			return openEnded{}, false
		}
	}
	s, holds, err := keys.EndedState(held.Root(), d.path)
	if err != nil {
		_ = held.Release()
		r.fail(d.path, err)
		return openEnded{}, false
	}
	return openEnded{path: d.path, held: held, state: s, holds: holds}, true
}

// endBeside removes each directory beside the owner state directory that [keys.CheckEndedRemovable] finds of 1 of accts or of
// no account, and keeps in Kept the ones that it judged to stay. With no account it judges none.
func (r *endRun) endBeside(ctx context.Context, accts []keys.Account) error {
	if len(accts) == 0 {
		return nil
	}
	owner := r.hold.Paths.Owner
	retired, err := localstate.RetiredDirs(owner)
	recovering, rerr := localstate.RecoveringDirs(owner)
	if err := errors.Join(err, rerr); err != nil {
		return err
	}
	removedAll := true
	for _, dir := range append(retired, recovering...) {
		removedAll = r.endOneBeside(ctx, dir, accts) && removedAll
	}
	if !removedAll {
		return errors.New("a directory beside the owner state directory could not be removed, and this state is what names its account to a rerun, so it was kept")
	}
	return nil
}

// endOneBeside reports false when dir could not be read to the end or removed and is in Failed. A dir that is judged to
// stay ([keys.ErrKept]), or that no longer exists, is no failure.
func (r *endRun) endOneBeside(ctx context.Context, dir string, accts []keys.Account) bool {
	held, err := r.lockBeside(dir)
	switch {
	case err != nil:
		r.fail(dir, err)
		return false
	case held == nil:
		return true
	}
	defer func() { _ = held.Release() }()
	s, err := keys.CheckEndedRemovable(held.Root(), dir, accts)
	switch {
	case errors.Is(err, keys.ErrKept):
		r.report.Kept = append(r.report.Kept, dir)
		say(r.p.Admin.Err, "Kept %s: %v\n", dir, err)
		return true
	case err != nil:
		r.fail(dir, err)
		return false
	}
	return r.remove(ctx, held, dir, s)
}

// lockBeside takes the locks of dir only once dir has passed [localstate.CheckPrivateDir], because the locks make files in
// it. A dir that no longer exists is nil with no error.
func (r *endRun) lockBeside(dir string) (*localstate.RetiredLock, error) {
	switch _, err := os.Lstat(dir); {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if err := localstate.CheckPrivateDir(dir); err != nil {
		return nil, fmt.Errorf("only a directory of yours that no one else can reach is removed by Tilism Access, and %w, so it was kept", err)
	}
	return r.hold.LockRetired(dir)
}

// remove ends what s kept of its device's keys outside dir and then deletes dir. A failure to end a key deletes nothing,
// because dir holds what finds the keys, and a rerun tries again.
func (r *endRun) remove(ctx context.Context, held *localstate.RetiredLock, dir string, s keys.State) bool {
	if err := r.p.Admin.RetireEnded(ctx, held.Root(), dir, s); err != nil {
		r.fail(dir, fmt.Errorf("not all that %s kept of its device's keys outside it could be removed, so it was kept: %w", dir, err))
		return false
	}
	if err := held.Remove(); err != nil {
		r.fail(dir, err)
		return false
	}
	r.report.Removed = append(r.report.Removed, dir)
	return true
}

// agentJoined is whether the agent directory dir holds the record of a join ([agentdir.Record.Joined]), or a record that can't be
// read, which may hold one.
func agentJoined(dir string) bool {
	rec, err := agentdir.Load(dir)
	return err != nil || rec.Joined()
}
