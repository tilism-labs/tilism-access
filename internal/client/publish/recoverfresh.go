package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// Stops of `--fresh-state`. Each comes before the swap, so it leaves the old state and its owner mode as they were.
var (
	// errFreshStateMany is 2 or more directories beside the owner state directory in which a recovery with a fresh state
	// began. A run makes one only when there is none, so tilism made at most 1 of them and can't tell which.
	errFreshStateMany = errors.New("a recovery with --fresh-state began in more than 1 directory beside the owner state directory")
	// errFreshStateHeld is a directory where a recovery with a fresh state began that holds an owner state, which no run of
	// tilism writes there.
	errFreshStateHeld = errors.New("the directory beside the owner state directory where a recovery with --fresh-state began holds an owner state")
	errStateInUse     = errors.New("--fresh-state retires only a state of this account whose keys the account has removed, so nothing was changed")
)

// freshApart keeps the steps of a run with --fresh-state in dir, beside the owner state directory, until its swap. old was read
// under the mode lock alone, so the swap retires the state that it reads again under its locks ([Publisher.swapFresh]).
type freshApart struct {
	dir     string
	old     keys.State
	retired string
}

// freshStateDir decides where a run with --fresh-state takes its steps, under the mode lock and before any owner lock. A dir of
// "" goes on in the owner state directory, which holds no owner state or this recovery's, and a state of another account is
// [errStateInUse] before anything is written.
func (p Publisher) freshStateDir(ctx context.Context, in machine.SetupInput, files appRecoverFiles, acct keys.Account) (freshApart, error) {
	owner := in.Paths.Owner
	recovering, err := recoveringDir(owner)
	if err != nil {
		return freshApart{}, err
	}
	present, err := localstate.OwnerStatePresent(owner)
	switch {
	case err != nil:
		return freshApart{}, err
	case !present:
		retired, err := p.finishSwap(ctx, in, recovering, files.pub)
		return freshApart{retired: retired}, err
	}
	// This read decides the run's path before any write. A command of another config base can still write the state under the
	// owner lock alone, so [Publisher.swapFresh] reads it again under both locks before it retires it.
	s, err := keys.Load(owner)
	switch {
	case err != nil:
		return freshApart{}, err
	case isThisRecovery(s, acct, files):
		return freshApart{}, nil
	case !s.OfAccount(acct):
		return freshApart{}, otherAccount(owner)
	}
	if err := checkSwapped(owner); err != nil {
		return freshApart{}, err
	}
	if recovering == "" {
		if recovering, err = localstate.MakeRecoveringDir(owner, p.Admin.Now()); err != nil {
			return freshApart{}, err
		}
	}
	return freshApart{dir: recovering, old: s}, nil
}

// checkSwapped holds dir, which the swap renames, to [localstate.CheckPrivateDir]: a rename moves a link and not the directory
// that it names, and a directory that others may reach would give them the state that the recovery writes in it.
func checkSwapped(dir string) error {
	if err := localstate.CheckPrivateDir(dir); err != nil {
		return fmt.Errorf("--fresh-state renames only a directory of yours that no one else can reach, and %w, so nothing was changed", err)
	}
	return nil
}

// recoveringDir is the directory beside owner where an earlier run with --fresh-state began, and "" when there is none. One that
// holds an owner state is [errFreshStateHeld], 2 of them are [errFreshStateMany], and 1 that fails [checkSwapped] is refused,
// because the swap renames it.
func recoveringDir(owner string) (string, error) {
	dirs, err := localstate.RecoveringDirs(owner)
	switch {
	case err != nil:
		return "", err
	case len(dirs) == 0:
		return "", nil
	case len(dirs) > 1:
		return "", fmt.Errorf("%w, %s, and a run takes up only 1, so nothing was changed. Move all but 1 of them out of that directory, and run this again", errFreshStateMany, strings.Join(dirs, " and "))
	}
	held, err := localstate.OwnerStatePresent(dirs[0])
	switch {
	case err != nil:
		return "", err
	case held:
		return "", fmt.Errorf("%w, which no run of Tilism Access writes there, so nothing was changed. Move %s out of that directory, and run this again", errFreshStateHeld, dirs[0])
	}
	if err := checkSwapped(dirs[0]); err != nil {
		return "", err
	}
	return dirs[0], nil
}

// isThisRecovery is whether s is the state of this recovery that a rerun with the same flags goes on from: the state of step 5
// for acct from FILE's recovery key whose pinned app key is the line of --pub under any label, because a rerun after the `label`
// wait gives another.
func isThisRecovery(s keys.State, acct keys.Account, files appRecoverFiles) bool {
	if resumed, err := s.CheckAppRecoverable(acct, files.recovery.Pub); err != nil || !resumed {
		return false
	}
	app, ok := s.PinnedAppKey()
	return ok && names.SameKey(app.Pub, keyLine(files.pub))
}

// finishSwap puts recovering in place of the owner state directory when a crash between the 2 renames of the swap left none, and
// returns the retired directory, or "" when it put nothing in place. It then ends what the retired state keeps of its device's
// keys outside its directory, other than app, and says a failure on stderr.
func (p Publisher) finishSwap(ctx context.Context, in machine.SetupInput, recovering string, app ssh.PublicKey) (string, error) {
	if recovering == "" {
		return "", nil
	}
	switch _, err := os.Lstat(in.Paths.Owner); {
	case err == nil:
		return "", nil
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("the owner state directory: %w", err)
	}
	retired, err := localstate.RetiredDirs(in.Paths.Owner)
	if err != nil {
		return "", err
	}
	if _, err := p.swapIn(in, recovering); err != nil {
		return "", err
	}
	if len(retired) == 0 {
		return "", nil
	}
	last := retired[len(retired)-1]
	old, err := keys.Load(last)
	if err == nil {
		err = p.Admin.RetireDevice(ctx, last, old, []ssh.PublicKey{app})
	}
	p.sayNotRetired(last, err)
	return last, nil
}

// sayNotRetired says err on stderr and never fails the run, because the swap is done by then and the head that step 4
// verified trusts none of those keys.
func (p Publisher) sayNotRetired(dir string, err error) {
	if err != nil {
		say(p.Admin.Err, "tilism: the old state is retired to %s, and not all that it kept of its device's keys outside that directory was removed, though the account trusts none of them: %v\n", dir, err)
	}
}

// recoverAppFresh runs steps 2 to 4 in apart.dir, so that a helper, a recovery key file or a head that fails leaves the old
// state and its owner mode as they were. A head that still holds a key of the old state's device is [errStateInUse] before the
// head's own checks, and only then is apart.dir swapped in ([Publisher.swapFresh]).
func (p Publisher) recoverAppFresh(ctx context.Context, in machine.SetupInput, files appRecoverFiles, acct keys.Account, flagsKey keys.Key, apart freshApart) error {
	fresh := in.Paths
	fresh.Owner = apart.dir
	// The owner lock of apart.dir is the run's owner lock to its end: the swap renames apart.dir to the owner directory, and
	// flock(2) locks the open file and not its name.
	lock, err := in.Lock.LockOwner(fresh)
	if err != nil {
		return p.endApp(noOwnState, flagsKey, acct, err)
	}
	defer func() { _ = lock.Release() }()
	own, err := p.Admin.PinAppRecoveryKeys(ctx, apart.dir, in.Owner, files.pub, keys.State{}, false, nil)
	if err != nil {
		return p.endApp(noOwnState, flagsKey, acct, err)
	}
	run := newAppRecoverRun(in, files, acct, own)
	run.paths = fresh
	if err := p.freshUpToSwap(ctx, in, files, &run, apart); err != nil {
		return p.endApp(noOwnState, flagsKey, acct, declared(own.Admin, err))
	}
	return p.endApp(in.Paths, flagsKey, acct, declared(own.Admin, p.recoverAppOn(ctx, run, true)))
}

func (p Publisher) freshUpToSwap(ctx context.Context, in machine.SetupInput, files appRecoverFiles, run *appRecoverRun, apart freshApart) error {
	if err := p.openAppRecoveryKey(ctx, in, files, run); err != nil {
		return err
	}
	head, err := p.walkAppHead(ctx, *run)
	if err != nil {
		return err
	}
	// removed is nil for a state that the swap may retire, which is a state of this account whose device's keys the verified
	// head does not hold, and the `state-in-use` refusal of any other.
	removed := func(old keys.State) error {
		switch {
		case !old.OfAccount(run.acct):
			return otherAccount(in.Paths.Owner)
		case old.HoldsDeviceKey(head.Doc()):
			return fmt.Errorf("your published policy, version %d, still holds a key of the device whose state the state directory %s holds, and %w. Remove that device with tilism key revoke on a device of the account that you kept, and then run this again", head.Doc().Version, in.Paths.Owner, errStateInUse)
		}
		return nil
	}
	if err := removed(apart.old); err != nil {
		return err
	}
	if err := p.holdAppHead(head.Doc(), *run, keys.State{}); err != nil {
		return err
	}
	retired, err := p.swapFresh(ctx, in, apart, removed, []ssh.PublicKey{files.pub, run.own.Read.Pub()})
	if err != nil {
		return err
	}
	run.paths, run.retired = in.Paths, retired
	return p.writeAppState(*run, head)
}

// swapFresh puts apart.dir in place of the owner state directory, taking the mode lock, apart.dir's owner lock, the owner directory's owner lock and
// last its login certificate lock, each without waiting, so a held one is [localstate.ErrBusy] before anything changes. The owner mode is marked
// started before the first rename, so a crash at any point leaves a mode that a rerun takes up.
func (p Publisher) swapFresh(ctx context.Context, in machine.SetupInput, apart freshApart, removed func(keys.State) error, keep []ssh.PublicKey) (string, error) {
	owner, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return "", err
	}
	defer func() { _ = owner.Release() }()
	ensure, err := localstate.TryEnsure(in.Paths.Owner)
	if err != nil {
		return "", err
	}
	defer func() { _ = ensure.Release() }()
	old, err := keys.Load(in.Paths.Owner)
	if err != nil {
		return "", err
	}
	if err := removed(old); err != nil {
		return "", err
	}
	stored, err := machine.Read(in.Paths.Mode)
	if err != nil {
		return "", err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Started); err != nil {
		return "", err
	}
	retired, err := p.swapIn(in, apart.dir)
	switch {
	case err != nil && retired == "":
		if werr := machine.Write(in.Paths.Mode, stored); werr != nil {
			return "", fmt.Errorf("%w, and the owner mode could not be put back as it was: %w", err, werr)
		}
		return "", err
	case err != nil:
		return "", err
	}
	p.sayNotRetired(retired, p.Admin.RetireDevice(ctx, retired, old, keep))
	return retired, nil
}

// otherAccount is the `state-in-use` refusal of a state directory dir that holds another account's state.
func otherAccount(dir string) error {
	return fmt.Errorf("the state directory %s holds the state of another account, and %w. Run tilism mode remove owner to take that account off this device, and then run this again", dir, errStateInUse)
}

func (p Publisher) swapIn(in machine.SetupInput, recovering string) (string, error) {
	if p.swapInOverride != nil {
		return p.swapInOverride(in.Paths, recovering)
	}
	return in.Lock.SwapIn(in.Paths, recovering, p.Admin.Now())
}
