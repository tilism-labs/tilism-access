package accounts

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/names"
)

type Runner interface {
	Output(runner.Cmd) ([]byte, error)
	Combined(runner.Cmd) ([]byte, error)
	WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (string, error)
	Rename(oldpath, newpath string) error
	Remove(path string) error
}

// callBound is the deadline of 1 tool call, which normally takes milliseconds, so a longer call is stuck and every
// revocation of the run waits behind it. It is on each call and never on a step of Apply, since a step's length grows
// with the document and a bound on it would refuse a large document.
const callBound = 60 * time.Second

// errPastBound is what a call that ran past its bound fails with. It wraps context.DeadlineExceeded to tell a hung tool
// from one that failed, and is its own error so that a bound is told from a deadline of the caller's.
var errPastBound = fmt.Errorf("a tool ran past its bound: %w", context.DeadlineExceeded)

type bounded struct {
	Runner
	limit time.Duration
	// trip, when set, is told of the first call that ran past limit, and ends the context that the calls of 1 Apply share.
	trip context.CancelCauseFunc
}

func (b bounded) Output(c runner.Cmd) ([]byte, error)   { return b.call(c, b.Runner.Output) }
func (b bounded) Combined(c runner.Cmd) ([]byte, error) { return b.call(c, b.Runner.Combined) }

// call runs c under the shorter of c's own deadline and the limit; a call that the limit ended fails with errPastBound
// and trips the context of its Apply, so every later call fails at once without running. A deadline ends the whole
// Apply because a hung tool blocks on a name service or lock that later calls need too.
func (b bounded) call(c runner.Cmd, run func(runner.Cmd) ([]byte, error)) ([]byte, error) {
	parent := cmp.Or(c.Ctx, context.Background())
	if cause := context.Cause(parent); errors.Is(cause, errPastBound) {
		return nil, cause
	}
	ctx, cancel := context.WithTimeout(parent, b.limit)
	defer cancel()
	c.Ctx = ctx
	out, err := run(c)
	if err != nil && parent.Err() == nil && ctx.Err() != nil {
		past := fmt.Errorf("%s ran past %v: %w", c.Name, b.limit, errPastBound)
		if b.trip != nil {
			b.trip(past)
		}
		err = errors.Join(past, err)
	}
	return out, err
}

func (e Env) callLimit() time.Duration { return cmp.Or(e.CallTimeout, callBound) }

// tool is the Runner for a command that reads or changes the host, with callBound on each call. The file methods
// (WriteTemp, Rename, Remove) are never run through it.
func (e Env) tool() Runner {
	return bounded{Runner: e.Runner, limit: e.callLimit(), trip: e.trip}
}

// endOnDeadline is ctx and e for 1 Apply, such that the first tool call to run past its bound ends ctx with that
// failure as its cause, and so fails every call after it.
func (e Env) endOnDeadline(ctx context.Context) (context.Context, Env, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	e.trip = cancel
	return ctx, e, func() { cancel(nil) }
}

// pastBound is the failure of a call of ctx's Apply that ran past its bound, or nil. A read folds a failed call into an
// unreadable account, so without it the Apply would go on.
func pastBound(ctx context.Context) error {
	if cause := context.Cause(ctx); errors.Is(cause, errPastBound) {
		return cause
	}
	return nil
}

type Env struct {
	Runner Runner
	// CallTimeout is the deadline of 1 tool call, and callBound when 0. Only tests set it.
	CallTimeout time.Duration
	// trip is set by endOnDeadline on the copy of Env that 1 Apply runs on.
	trip context.CancelCauseFunc
	// Host is the host's files, rooted at "/", which Apply only reads: os.DirFS("/") in production. The files that sudo
	// commands run are the 1 exception, which rootowned walks on the host itself.
	Host     fs.FS
	Platform platform.Platform
	// Tools is the runner.Tools whose Have built Platform. Apply asks it after each argv the platform gives, so that a
	// tool it found unsafe stops the run.
	Tools *runner.Tools
	// KeysDir is the directory of the key files that apply's own sshd drop-in points AuthorizedKeysFile at. A file
	// there is tilism's, so Apply does not count it as a way into an existing account.
	KeysDir string
}

type Result struct {
	// Ran is the steps that ran to the end, in order. A step that failed, or that was never reached, is not in it.
	Ran []Step
	// Refused is the refusals of the plan: a refused account keeps what its kind of refusal leaves it, and the steps for
	// every other account run all the same.
	Refused []error
	// Lost is the accounts that the host lacks and that a removal of Ran took a membership of ours from, which the record
	// forgets with that removal. A caller says so once, since the next run no longer sees them.
	Lost []string
}

// Apply reads the host, plans and runs the steps, and a failed read runs nothing. Every takeaway runs even when another or
// its before failed, and the steps that give access follow and stop at the first failure. before, which may be nil, is
// called ahead of each step, and its failure stops the run before any step that gives access.
func (e Env) Apply(ctx context.Context, w Want, rec Record, before func(Step) error) (Result, error) {
	ctx, e, stop := e.endOnDeadline(ctx)
	defer stop()
	c, err := e.read(ctx, w, rec)
	if err == nil {
		err = pastBound(ctx)
	}
	if err != nil {
		return Result{}, err
	}
	take, give, refused := plan(w, c)
	res := Result{Refused: refused}
	res.Ran, err = e.runTakeaways(ctx, take, before)
	res.Lost = c.lost(res.Ran)
	if err != nil {
		return res, err
	}
	ran, err := e.runSteps(ctx, give, before)
	res.Ran = append(res.Ran, ran...)
	return res, err
}

func (c Current) lost(ran []Step) []string {
	var names []string
	for _, s := range ran {
		if _, has := c.Accounts[s.Account]; s.Kind == RemoveFromGroup && !has && !slices.Contains(names, s.Account) {
			names = append(names, s.Account)
		}
	}
	return names
}

// Gone is the accounts of rec.Created that the host lacks, which the caller forgets ([Record.Forget]) before the next
// Apply. Unread is the names that the name service cannot answer for (nss.ErrRead), which stay in Created, since only
// proven absence is forgotten.
func (e Env) Gone(ctx context.Context, rec Record) (gone, unread []string, err error) {
	for _, name := range rec.Created {
		switch _, found, err := e.nss().Getent(ctx, "passwd", name); {
		case errors.Is(err, nss.ErrRead):
			unread = append(unread, name)
		case err != nil:
			return nil, nil, err
		case !found:
			gone = append(gone, name)
		}
	}
	return gone, unread, nil
}

var (
	ErrNoNologin = errors.New("accounts: the host has no no-login shell for the probe account")
	// ErrProbeAccount is an existing account of the probe's name that is not the one tilism makes, so that a login as it
	// says nothing about the KRL.
	ErrProbeAccount = errors.New("accounts: the probe account is not the account Tilism Access makes")
)

// EnsureProbeAccount makes the account that the login probe logs in as, with no home, the password field "*", a no-login
// shell and no group but a primary one of its own name. An existing account is adopted only when rec.Created names it
// and it matches, and an account that tilism did not make is never changed.
func (e Env) EnsureProbeAccount(ctx context.Context, rec Record, before func(Step) error) error {
	entry, found, err := e.nss().Getent(ctx, "passwd", names.ProbeAccount)
	if err != nil {
		return err
	}
	shell, ok := e.Platform.NologinShell()
	if !ok {
		return ErrNoNologin
	}
	if found {
		return e.adoptProbeAccount(ctx, rec, entry, shell)
	}
	step := Step{Kind: CreateAccount, Account: names.ProbeAccount}
	if before != nil {
		if err := before(step); err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
	}
	if err := e.createProbeAccount(ctx, shell); err != nil {
		if groupExists(err) {
			return fmt.Errorf("the group %q exists, and Tilism Access joins the probe account to no group but one that it makes: an "+
				"interrupted creation can leave the group, so remove it, and the next run makes the group and the account: %w",
				names.ProbeAccount, err)
		}
		return fmt.Errorf("the probe account %q is not made: %w", names.ProbeAccount, err)
	}
	_, err = e.setProbePassword(ctx)
	return err
}

// groupExists is whether a failure of createProbeAccount says that the probe's group is there already, by useradd's exit
// status 9 or the exact C-locale texts of pw groupadd and BusyBox's addgroup. A bare "exists" would also match the "File
// exists" of a stale lock file.
func groupExists(err error) bool {
	if code, ok := runner.ExitCode(err); ok && code == 9 {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, fmt.Sprintf("group name `%s' already exists", names.ProbeAccount)) ||
		strings.Contains(msg, fmt.Sprintf("group '%s' in use", names.ProbeAccount))
}

// createProbeAccount makes the probe account's group first where the account tool does not, since BusyBox's adduser
// would put a system account in nogroup and pw useradd takes the default group of pw.conf.
func (e Env) createProbeAccount(ctx context.Context, shell string) error {
	if group, ok := e.Platform.CreateProbeGroup(names.ProbeAccount); ok {
		if err := e.exec(ctx, group); err != nil {
			return err
		}
	}
	return e.exec(ctx, e.Platform.CreateProbeAccount(names.ProbeAccount, shell))
}

// setProbePassword runs the platform's step that sets the probe account's password field to "*", and says whether the
// platform has one. A platform has none where creating the account sets the field.
func (e Env) setProbePassword(ctx context.Context) (bool, error) {
	a, ok := e.Platform.SetProbePassword(names.ProbeAccount)
	if !ok {
		return false, nil
	}
	return true, e.exec(ctx, a)
}

// adoptProbeAccount is nil when the passwd entry is the probe account that tilism made, and ErrProbeAccount with the first
// difference otherwise. A password field that differs is set again only after the other fields have passed, so that
// nothing is changed on an account that is refused.
func (e Env) adoptProbeAccount(ctx context.Context, rec Record, entry, shell string) error {
	f := strings.Split(entry, ":")
	if !slices.Contains(rec.Created, names.ProbeAccount) {
		return fmt.Errorf("%w: Tilism Access did not make it", ErrProbeAccount)
	}
	if len(f) != 7 {
		return fmt.Errorf("%w: %q is not a passwd entry", ErrProbeAccount, entry)
	}
	fields, err := e.passwordFields()
	if err != nil {
		return err
	}
	groupProblem, err := e.probeGroupProblem(ctx, f[3])
	if err != nil {
		return err
	}
	switch {
	case f[6] != shell:
		return fmt.Errorf("%w: its shell is %q, not %q", ErrProbeAccount, f[6], shell)
	case f[5] != names.ProbeHome:
		return fmt.Errorf("%w: its home is %q, not %q", ErrProbeAccount, f[5], names.ProbeHome)
	case groupProblem != "":
		return fmt.Errorf("%w: %s", ErrProbeAccount, groupProblem)
	case fields[names.ProbeAccount] != "*":
		return e.repairProbePassword(ctx)
	}
	return nil
}

// probeGroupProblem is "" when the probe account is in 1 group, the local one named for it, known by its gid from
// etc/group, since a directory can serve a group of the same name with another gid. Repeats of the primary gid in `id -G`
// are that 1 group.
func (e Env) probeGroupProblem(ctx context.Context, primary string) (string, error) {
	own, found, err := e.nss().LocalGID(names.ProbeAccount)
	if err != nil {
		return "", err
	}
	gids, err := e.nss().GroupIDs(ctx, names.ProbeAccount)
	if err != nil {
		return "", err
	}
	switch {
	case !found || primary != own:
		return fmt.Sprintf("its primary group has gid %s, which is not that of the local group %q that Tilism Access makes for it "+
			"(an account that an earlier build made with -N is one such): %s",
			primary, names.ProbeAccount, wrongPrimaryAdvice(found)), nil
	case len(gids) == 0 || slices.ContainsFunc(gids, func(g string) bool { return g != own }):
		return fmt.Sprintf("it is in other groups than its own (gids %s, its own is %s)", strings.Join(gids, " "), own), nil
	}
	return "", nil
}

// wrongPrimaryAdvice is what to remove so that 1 run recovers an account whose primary gid is not the local group's. A
// group of another name that the account is in is not tilism's to remove.
func wrongPrimaryAdvice(localGroup bool) string {
	if localGroup {
		return fmt.Sprintf("remove the account %[1]s and the local group %[1]s, and the next run makes both again", names.ProbeAccount)
	}
	return fmt.Sprintf("remove only the account %s, and not the group it is in, and the next run makes it again", names.ProbeAccount)
}

// repairProbePassword sets the password field of the probe account that tilism made, since a crash between adduser and
// chpasswd leaves the "!" that sshd reads as a locked account. Where useradd made it, a field that differs was changed
// by someone else and is refused with ErrProbeAccount.
func (e Env) repairProbePassword(ctx context.Context) error {
	ok, err := e.setProbePassword(ctx)
	if !ok {
		return fmt.Errorf("%w: its password field is not \"*\", and this host's account tool sets it at creation only", ErrProbeAccount)
	}
	return err
}

// runSteps runs steps in order and stops at the first failure. It says which steps ran.
func (e Env) runSteps(ctx context.Context, steps []Step, before func(Step) error) ([]Step, error) {
	return e.runEach(ctx, steps, before, false)
}

// runTakeaways runs every step whose own run did not fail, and joins the failures, those of before too. A takeaway is never
// held off by what a caller could not write down.
func (e Env) runTakeaways(ctx context.Context, steps []Step, before func(Step) error) ([]Step, error) {
	return e.runEach(ctx, steps, before, true)
}

// runEach runs steps in order, and stops before any step once ctx is done, so a cancelled run removes nothing. A failure
// of a non-nil before stops the run too, since what the caller cannot write down it must not have done. With keepGoing,
// the failures are joined and the run goes on.
func (e Env) runEach(ctx context.Context, steps []Step, before func(Step) error, keepGoing bool) (ran []Step, err error) {
	var failed []error
	for _, s := range steps {
		if ctx.Err() != nil {
			failed = append(failed, fmt.Errorf("%s: %w", s, context.Cause(ctx)))
			break
		}
		if before != nil {
			if err := before(s); err != nil {
				failed = append(failed, fmt.Errorf("%s: %w", s, err))
				if !keepGoing {
					break
				}
			}
		}
		if err := e.runStep(ctx, s); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", s, err))
			if keepGoing {
				continue
			}
			break
		}
		ran = append(ran, s)
	}
	return ran, errors.Join(failed...)
}

func (e Env) runStep(ctx context.Context, s Step) error {
	switch s.Kind {
	case CreateAccount:
		return e.exec(ctx, e.Platform.CreateAccount(s.Account))
	case AddToGroup:
		return e.exec(ctx, e.Platform.AddToGroup(s.Account, s.Group))
	case RemoveFromGroup:
		return e.removeFromGroup(ctx, s)
	case WriteSudoers:
		return e.writeSudoers(ctx, s)
	case RemoveSudoers:
		if err := e.Runner.Remove(e.dropIn(s.Account)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return fmt.Errorf("accounts: unknown step kind %d", s.Kind)
}

// removeFromGroup does nothing when `id -nG`, or else the local group file (nss.Reader.LocalMember), shows that the
// account is not in the group, since gpasswd would fail and stop the run before the steps after it. When neither can say,
// the removal runs and its failure stands.
func (e Env) removeFromGroup(ctx context.Context, s Step) error {
	groups, err := e.nss().GroupNames(ctx, s.Account)
	if err == nil && !slices.Contains(groups, s.Group) {
		return nil
	}
	if err != nil {
		if listed, err := e.nss().LocalMember(s.Group, s.Account); err == nil && !listed {
			return nil
		}
	}
	return e.exec(ctx, e.Platform.RemoveFromGroup(s.Account, s.Group))
}

// exec runs what the platform asked for, unless a tool that the platform asked about was unsafe.
func (e Env) exec(ctx context.Context, a platform.Argv) error {
	if err := e.Tools.Err(); err != nil {
		return err
	}
	cmd := runner.Cmd{Ctx: ctx, Name: a.Name, Args: a.Args}
	if a.Stdin != "" {
		cmd.Stdin = strings.NewReader(a.Stdin)
	}
	out, err := e.tool().Combined(cmd)
	if err != nil {
		return fmt.Errorf("%s: %w: %s", a.Name, err, bytes.TrimSpace(out))
	}
	return nil
}

func (e Env) dropIn(account string) string {
	return path.Join(e.Platform.Profile().SudoersDir, sudoersPrefix+account)
}

// writeSudoers installs the drop-in only after visudo accepts the very file that is renamed into place.
func (e Env) writeSudoers(ctx context.Context, s Step) error {
	tmp, err := e.checkedTemp(ctx, s.Content)
	if tmp == "" {
		return err
	}
	if err == nil {
		err = e.Runner.Rename(tmp, e.dropIn(s.Account))
	}
	if err != nil {
		return errors.Join(err, e.Runner.Remove(tmp))
	}
	return nil
}

// checkedTemp writes content to a temporary file of the sudoers directory and has visudo check it. The name starts with
// a dot, which sudo's includedir skips, so a half-written file is never read as a rule.
func (e Env) checkedTemp(ctx context.Context, content string) (string, error) {
	tmp, err := e.Runner.WriteTemp(e.Platform.Profile().SudoersDir, ".tlmaccess-check-", []byte(content), 0o440)
	if err != nil {
		return "", err
	}
	return tmp, e.exec(ctx, platform.Argv{Name: "visudo", Args: []string{"-cf", tmp}})
}

// probeDropIn is whether visudo refuses a drop-in of 1 command, checked as writeSudoers checks each drop-in. A probe that
// fails while ctx is live counts, so a host where no drop-in can be checked keeps none but the root account's. Once ctx is
// done the probe says nothing, since a cancelled visudo dies by a signal too.
func (e Env) probeDropIn(ctx context.Context, w Want, securePath string) string {
	if !slices.ContainsFunc(slices.Collect(maps.Values(w.Accounts)), func(a Access) bool { return len(a.commands()) > 0 }) {
		return ""
	}
	tmp, err := e.checkedTemp(ctx, Access{Sudo: []string{"/usr/bin/true"}}.sudoers("root", securePath))
	if tmp != "" {
		_ = e.Runner.Remove(tmp) // a file that stays is skipped by sudo, and the next probe writes another
	}
	const form = "a drop-in that runs each command in / (CWD=/, which sudo reads since 1.9.3) with the drop-in's secure_path"
	switch code, exited := runner.ExitCode(err); {
	case err == nil || ctx.Err() != nil:
		return ""
	case !exited:
		return "this host's visudo could not be run to check " + form + " (" + err.Error() + ")"
	case code < 0:
		return "this host's visudo was killed by a signal while it checked " + form
	}
	version := "whose version visudo -V does not give"
	if out, err := e.tool().Output(runner.Cmd{Ctx: ctx, Name: "visudo", Args: []string{"-V"}}); err == nil {
		if line, _, _ := strings.Cut(string(out), "\n"); line != "" {
			version = canon.Quote([]byte(line))
		}
	}
	return "this host's visudo (" + version + ") refuses " + form
}
