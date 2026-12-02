package accounts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// homeBase is where useradd and pw put a new account's home unless the host's own defaults say otherwise, so a host
// that moved it is not covered by ErrHomeExists.
const homeBase = "home"

// Record is what tilism remembers about earlier runs, kept by the caller. plan never reads a file for it.
type Record struct {
	// Applied is the (account, group) pairs of the applied grants document. A pair in it is never refused again, so a
	// group that joins the root-group table later cannot make the host refuse its own applied state.
	Applied []rootgroups.Pair `bundle:"applied,omitempty"`
	// Ours is the memberships that tilism added to an account. Only these are ever taken back: a membership the account
	// had before, or got by hand, is not tilism's to remove.
	Ours []rootgroups.Pair `bundle:"ours,omitempty"`
	// Created is the accounts that tilism made. The caller adds an account to it before the step that creates it runs, so
	// that a crash never leaves an account that tilism made and the record does not name.
	Created []string `bundle:"created,omitempty"`
}

// CreatedSet is Created as the set that a render reads, for every render and for the applied report's server accounts
// alike, so that the 2 read the same accounts.
func (r Record) CreatedSet() map[string]bool {
	set := make(map[string]bool, len(r.Created))
	for _, a := range r.Created {
		set[a] = true
	}
	return set
}

// Account is an account that the host has, or one that its name service could not answer for (unreadable).
type Account struct {
	// UID is the uid as a decimal number, so that "0" is the only spelling of root's.
	UID string
	// Groups is every group the account is in, as `id -nG` lists them. GroupsUnread is that `id` failed, so nothing can
	// be said of a membership being there.
	Groups       []string
	GroupsUnread bool
	// Service is that the uid is outside the host's regular range, where daemons' accounts are.
	Service bool
	// Locked is that the password cannot be used, known only when LockUnread is not set, and WayIn is the first way in
	// other than apply's own, or "" for none. Locked's zero value (a usable password) refuses, as does a WayIn that is set.
	Locked     bool
	LockUnread bool
	WayIn      string
	// Unread is why the host could not say who logs in as the account, or nil; these are failures of the host, which the
	// account's holder cannot cause. Its Groups are still read when `id` answers, so that what the document dropped can be
	// taken back.
	Unread error
	// WayInUnread is why a way in of the account's own could not be looked for, or nil. The holder can cause it, and a way
	// in that cannot be ruled out counts as one.
	WayInUnread error
}

type Current struct {
	Record
	// Accounts holds the accounts that exist, among those the document names and those that the record has memberships of,
	// and those of them that the name service could not answer for (unreadable).
	Accounts map[string]Account
	// Groups says whether each group a role names exists. A group that the name service could not answer for, or whose
	// entry does not parse, is false.
	Groups map[string]bool
	// Aliases names, for a group of a role that has the gid of a group on rootgroups' list, that listed group, so plan
	// treats it as listed.
	Aliases map[string]string
	// AliasGap is why a listed group's gid could not be read, or nil, so a group of a role may have the gid of a listed one
	// without Aliases showing it. plan then refuses every newly granted group, and that is intended.
	AliasGap error
	// HomeTaken says, for an account that the document names and that does not exist, whether its home directory does. It
	// is also true when the home could not be looked at, and HomeUnread says why.
	HomeTaken map[string]bool
	// HomeUnread is the error of looking at the home of an account that HomeTaken counts as there for that reason. It only
	// words the refusal: judge decides on HomeTaken alone.
	HomeUnread map[string]error
	// Sudoers is the content of each drop-in of this package, by account. A drop-in that is not a regular file has "".
	Sudoers map[string]string
	// Foreign says, for an account, that the file where its drop-in goes is a regular file that is not this package's.
	Foreign map[string]bool
	// Replaceable says, for each account, which of its sudo commands run a file someone other than root can replace, or
	// find code where the caller chooses it, and why. The verdict holds until the next apply judges again.
	Replaceable map[string]map[string]string
	// SecurePath is the PATH that the drop-ins give their commands: the platform's root-owned standard directories,
	// separated by ":".
	SecurePath string
	// OldSudo is why this host's visudo refuses the drop-in's form or cannot check it, or "" when it accepts it, when read
	// had no command to probe it, or when ctx was done.
	OldSudo string
}

// survey is what read learns once and every inspected account shares. A failure to learn it comes back as the Unread of
// each account that needs it, so that a host that cannot be inspected still has its revocations planned.
type survey struct {
	first, last int
	matchWayIn  string
	matchErr    error
	locks       map[string]bool
	locksErr    error
}

// read asks the host about everything plan decides on, and fails only on a failure that says nothing about 1 account, so
// that 1 account or group the host cannot answer for never stops the takeaways of every other. A lookup is an absent
// account only when the name service can say so. An account that cannot be inspected comes back with Unread or WayInUnread
// set, and plan refuses it and still plans every other.
func (e Env) read(ctx context.Context, w Want, rec Record) (Current, error) {
	if _, listed := rootgroups.FamilyOf(string(w.Family)); !listed {
		return Current{}, fmt.Errorf("%w: %q", ErrFamily, w.Family)
	}
	c := Current{Record: rec, Accounts: map[string]Account{}, Groups: map[string]bool{}, Aliases: map[string]string{}, HomeTaken: map[string]bool{}, HomeUnread: map[string]error{}}
	var s survey
	var err error
	if s.first, s.last, err = e.Platform.RegularUIDs(); err != nil {
		return Current{}, err
	}
	s.matchWayIn, s.matchErr = e.matchWayIn()
	s.locks, s.locksErr = e.passwordLocks()
	wanted := w.names()
	lookups := slices.Clone(wanted)
	for _, p := range rec.Ours {
		lookups = append(lookups, p.Account)
	}
	for _, name := range slices.Compact(slices.Sorted(slices.Values(lookups))) {
		listed := slices.Contains(wanted, name)
		a, exists, err := e.account(ctx, name, s, listed)
		if err != nil {
			return Current{}, err
		}
		switch {
		case exists:
			c.Accounts[name] = a
		case listed:
			taken, err := e.taken(path.Join(homeBase, name))
			// a home that root cannot look at may be there, and creating the account over it is not worth the risk
			c.HomeTaken[name] = taken || err != nil
			if err != nil {
				c.HomeUnread[name] = err
			}
		}
	}
	var rootGIDs map[string]string
	for _, p := range w.pairs() {
		if _, done := c.Groups[p.Group]; done {
			continue
		}
		entry, found, err := e.nss().Getent(ctx, "group", p.Group)
		if err != nil && !errors.Is(err, nss.ErrRead) {
			return Current{}, err
		}
		gid, gidErr := nss.GroupGID(entry)
		c.Groups[p.Group] = found && gidErr == nil
		if !c.Groups[p.Group] {
			continue
		}
		if rootGIDs == nil {
			if rootGIDs, c.AliasGap, err = e.nss().GIDs(ctx, rootgroups.Groups(w.Family)); err != nil {
				return Current{}, err
			}
		}
		if root, ok := rootGIDs[gid]; ok && root != p.Group {
			c.Aliases[p.Group] = root
		}
	}
	dirs := e.Platform.SecurePath()
	c.SecurePath = strings.Join(dirs, ":")
	c.Replaceable = e.replaceable(w, dirs)
	if c.Sudoers, c.Foreign, err = e.readSudoers(); err != nil {
		return c, err
	}
	c.OldSudo = e.probeDropIn(ctx, w, c.SecurePath)
	return c, nil
}

// replaceable is Current.Replaceable. A directory of dirs, or an entry in it, that someone other than root can change
// leaves out every command, and the walk uses the host's own filesystem, not an fs.FS, because it needs each entry's
// owner and its filesystem's type.
func (e Env) replaceable(w Want, dirs []string) map[string]map[string]string {
	var out map[string]map[string]string
	judged := map[string]string{}
	lines, readErr := readSudoersDefaults(e.Host, e.Platform.Sudoers())
	shebangMax := e.Platform.ShebangMax()
	pathWhy := ""
	for _, d := range dirs {
		if why := searched(d); why != "" {
			pathWhy = "the drop-in's secure_path holds " + d + ", where " + why
			break
		}
	}
	for name, a := range w.Accounts {
		whole := defaultsFor(lines, readErr, name, strings.Join(dirs, ":"))
		if whole == "" {
			whole = pathWhy
		}
		for _, command := range a.commands() {
			why := whole
			if why == "" {
				v, done := judged[command]
				if !done {
					v = sudoPathProblem(command, dirs, shebangMax)
					judged[command] = v
				}
				why = v
			}
			if why == "" {
				continue
			}
			if out[name] == nil {
				if out == nil {
					out = map[string]map[string]string{}
				}
				out[name] = map[string]string{}
			}
			out[name][command] = why
		}
	}
	return out
}

func (e Env) nss() nss.Reader { return nss.Reader{Runner: e.tool(), Host: e.Host} }

// account reports found when the account goes into Current.Accounts; a passwd lookup that is nss.ErrRead is found and
// unreadable, and any other failure of it is an error. Any other failure about an account that exists comes back as Unread
// or WayInUnread, and the groups are read apart so that the memberships that the document dropped are still taken back.
func (e Env) account(ctx context.Context, name string, s survey, inspect bool) (Account, bool, error) {
	line, found, err := e.nss().Getent(ctx, "passwd", name)
	if errors.Is(err, nss.ErrRead) {
		return unreadable(err), true, nil
	}
	if err != nil || !found {
		return Account{}, false, err
	}
	var a Account
	groups, groupsErr := e.nss().GroupNames(ctx, name)
	a.Groups, a.GroupsUnread = groups, groupsErr != nil
	a.Unread = errors.Join(groupsErr, e.describe(ctx, &a, name, line, s, inspect))
	return a, true, nil
}

// unreadable is an account that the name service could not answer for (why wraps nss.ErrRead), of which nothing is known.
// plan treats it as narrowOnly, so each membership of ours that the document dropped is taken back.
func unreadable(why error) Account {
	return Account{Unread: why, GroupsUnread: true, LockUnread: true}
}

// describe returns the failure of the host that kept it from knowing more (Account.Unread). An account that is to be
// inspected starts with its lock unread and inspect clears that, so that an early return never leaves the zero value of a
// usable password.
func (e Env) describe(ctx context.Context, a *Account, name, line string, s survey, inspect bool) error {
	a.LockUnread = inspect
	uid, home, err := nss.ParsePasswd(line, name)
	if err != nil {
		return err
	}
	a.UID, a.Service = strconv.Itoa(uid), uid < s.first || uid > s.last
	if !inspect {
		return nil
	}
	return e.inspect(ctx, a, name, home, s)
}

func (e Env) taken(p string) (bool, error) {
	_, err := fs.Lstat(e.Host, p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// readSudoers reads only the regular files with this package's prefix that start with its header, since a file that
// something else wrote under the prefix is not plan's to remove or overwrite; foreign names the accounts of those. A
// link under the prefix counts as a drop-in with no content, because apply never makes one.
func (e Env) readSudoers() (ours map[string]string, foreign map[string]bool, err error) {
	dir := strings.TrimPrefix(e.Platform.Profile().SudoersDir, "/")
	entries, err := fs.ReadDir(e.Host, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	ours, foreign = map[string]string{}, map[string]bool{}
	for _, ent := range entries {
		account, named := strings.CutPrefix(ent.Name(), sudoersPrefix)
		if !named || !names.ValidAccount(account) || ent.IsDir() {
			continue
		}
		if !ent.Type().IsRegular() {
			ours[account] = ""
			continue
		}
		b, err := fs.ReadFile(e.Host, path.Join(dir, ent.Name()))
		if err != nil {
			return nil, nil, err
		}
		if strings.HasPrefix(string(b), sudoersHeader) {
			ours[account] = string(b)
		} else {
			foreign[account] = true
		}
	}
	return ours, foreign, nil
}
