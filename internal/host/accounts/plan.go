package accounts

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// The refusals of plan. A caller tests them with errors.Is; the kind of a refusal (refusalKind) is decided by judge
// alone.
var (
	// ErrRootGroup is a newly granted membership of a group that reaches root. A group that cannot be shown not to
	// reach root (Current.AliasGap) counts.
	ErrRootGroup = errors.New("accounts: an account newly joins a group that reaches root")
	// ErrHomeExists is an account that does not exist and whose home directory is already there, or that root could not
	// look at. useradd and pw adopt such a home, with whatever .ssh/authorized_keys a deleted account left in it.
	ErrHomeExists = errors.New("accounts: a new account's home directory already exists")
	// ErrNoGroup is a group of a role that the host does not have, or that its name service could not answer for. A role
	// never creates one.
	ErrNoGroup   = errors.New("accounts: a role names a group the host does not have")
	ErrRootAlias = errors.New("accounts: an existing account has uid 0")
	// ErrOwnLogin is an existing account that something other than an approved certificate could log in as. Giving it sudo
	// or a group would hand that to whoever holds it.
	ErrOwnLogin = errors.New("accounts: an existing account has a password or a way in of its own")
	// ErrServiceAccount is an existing account outside the host's regular uids, below them or above. Daemons run as
	// such an account, and a group or a sudo rule for it would give that to anything that gets into one of them.
	ErrServiceAccount = errors.New("accounts: an existing account is a service account")
	// ErrForeignDropIn is an account whose drop-in file is not this package's; writing it would replace what somebody
	// else put under the prefix.
	ErrForeignDropIn = errors.New("accounts: the file where an account's sudoers drop-in goes is not apply's")
	// ErrUninspected is an account that the host could not say who logs in as (Account.Unread). The failure is the
	// host's, since the account's holder cannot cause it.
	ErrUninspected = errors.New("accounts: an account could not be inspected")
	// ErrReplaceableCommand is a sudo command that runs a file someone other than root can replace, or code that the
	// caller chooses through the working directory, the PATH or the environment. The command is left out of the
	// drop-in, an applied one included, and the account keeps the rest.
	ErrReplaceableCommand = errors.New("accounts: someone other than root can replace what a sudo command runs")
	// ErrOldSudo is an account with sudo commands on a host whose visudo refuses the drop-in's form, or cannot check it.
	// Every command of the account is left out of its drop-in, which then goes.
	ErrOldSudo = errors.New("accounts: this host's sudo cannot fix a command's working directory and PATH")
)

type Kind uint8

const (
	CreateAccount Kind = iota + 1
	AddToGroup
	RemoveFromGroup
	WriteSudoers
	RemoveSudoers
)

// Step is 1 change to the host. Account is the account it is about, Group the group of the 2 group steps, and Content
// the text of the drop-in that WriteSudoers installs.
type Step struct {
	Kind    Kind
	Account string
	Group   string
	Content string
}

func (s Step) String() string {
	switch s.Kind {
	case CreateAccount:
		return "create account " + s.Account
	case AddToGroup:
		return fmt.Sprintf("add %s to group %s", s.Account, s.Group)
	case RemoveFromGroup:
		return fmt.Sprintf("remove %s from group %s", s.Account, s.Group)
	case WriteSudoers:
		return "write the sudoers drop-in of " + s.Account
	case RemoveSudoers:
		return "remove the sudoers drop-in of " + s.Account
	}
	return fmt.Sprintf("unknown step %d", s.Kind)
}

// refusalKind is what a refusal takes from the account it is about: a fact that the account's holder can cause is a login
// refusal, and a failure of the host says nothing about who logs in. The kinds are ordered, and an account is treated by
// the strongest kind that any of its refusals has.
type refusalKind uint8

const (
	// skipGrant is a refusal of 1 thing that the document asks for. Only that membership is not added, or only those
	// commands are left out of the drop-in, and the rest of the account is brought to the document.
	skipGrant refusalKind = iota + 1
	// narrowOnly is a refusal that says nothing about who logs in as the account: the host could not be read. The account
	// gets no widening and only what the document dropped is taken back, so an outage never strips an account of what the
	// document gives it.
	narrowOnly
	// revokeAll is a refusal where tilism cannot vouch for who logs in as the account. Its drop-in and every membership that
	// tilism added (Record.Ours) are taken back, even a membership that the document still lists.
	revokeAll
)

type verdict struct {
	kind             refusalKind
	errs             []error
	groups, commands map[string]bool
}

// plan is the steps that bring the host from c to w, and the refusals of the accounts it leaves alone; it changes nothing
// and reads nothing. A refusal never blocks a revocation, and take, the steps that take access away, runs before give. In
// give, the drop-ins of new accounts come last, so that no account has sudo before it exists.
func plan(w Want, c Current) (take, give []Step, refused []error) {
	listed := w.names()
	verdicts := make(map[string]verdict, len(listed))
	for _, name := range listed {
		v := w.judge(c, name)
		verdicts[name] = v
		refused = append(refused, v.errs...)
	}
	for _, name := range slices.Sorted(maps.Keys(c.Accounts)) {
		if a := c.Accounts[name]; a.Unread != nil && !slices.Contains(listed, name) {
			refused = append(refused, fmt.Errorf("%w: %s: %w", ErrUninspected, name, a.Unread))
		}
	}
	granted := w.without(verdicts)
	var takeaways, memberships, rewrites, widen, installs []Step
	for _, name := range listed {
		v := verdicts[name]
		current, present := c.Sudoers[name]
		have, exists := c.Accounts[name]
		content := granted.sudoers(name, c.SecurePath)
		narrowed := granted.narrowedSudoers(name, current, c.SecurePath)
		switch v.kind {
		case revokeAll:
			content = ""
		case narrowOnly:
			content = narrowed
		case skipGrant:
		}
		switch {
		case content == "":
			if present {
				takeaways = append(takeaways, Step{Kind: RemoveSudoers, Account: name})
			}
		case content == current:
		case content == narrowed:
			takeaways = append(takeaways, Step{Kind: WriteSudoers, Account: name, Content: content})
		case exists:
			rewrites = append(rewrites, Step{Kind: WriteSudoers, Account: name, Content: content})
		default:
			installs = append(installs, Step{Kind: WriteSudoers, Account: name, Content: content})
		}
		if v.kind >= narrowOnly {
			continue
		}
		if !exists {
			widen = append(widen, Step{Kind: CreateAccount, Account: name})
		}
		for _, g := range w.Accounts[name].Groups {
			if !v.groups[g] && (!exists || !slices.Contains(have.Groups, g)) {
				widen = append(widen, Step{Kind: AddToGroup, Account: name, Group: g})
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(c.Sudoers)) {
		if !slices.Contains(listed, name) {
			takeaways = append(takeaways, Step{Kind: RemoveSudoers, Account: name})
		}
	}
	for _, p := range c.Ours {
		have, exists := c.Accounts[p.Account]
		dropped := verdicts[p.Account].kind == revokeAll || !slices.Contains(w.Accounts[p.Account].Groups, p.Group)
		if dropped && (!exists || have.GroupsUnread || slices.Contains(have.Groups, p.Group)) {
			memberships = append(memberships, Step{Kind: RemoveFromGroup, Account: p.Account, Group: p.Group})
		}
	}
	return slices.Concat(takeaways, memberships), slices.Concat(rewrites, widen, installs), refused
}

// judge is every refusal of w for the account on a host in state c, with its kind, and the 1 place that decides what a
// refusal takes. An existing account is adopted only if it has a regular uid and nothing but an approved certificate can
// log in as it.
func (w Want) judge(c Current, name string) verdict {
	var v verdict
	refuse := func(kind refusalKind, err error) {
		v.kind = max(v.kind, kind)
		v.errs = append(v.errs, err)
	}
	for _, p := range w.pairsOf(name) {
		if err := c.refuseGrant(w.Family, p); err != nil {
			refuse(skipGrant, err)
			if v.groups == nil {
				v.groups = map[string]bool{}
			}
			v.groups[p.Group] = true
		}
	}
	leaveOut := func(command string) {
		if v.commands == nil {
			v.commands = map[string]bool{}
		}
		v.commands[command] = true
	}
	commands := w.Accounts[name].commands()
	if c.OldSudo != "" && len(commands) > 0 {
		refuse(skipGrant, fmt.Errorf("%w: %s's %d sudo commands are left out of its drop-in, because %s", ErrOldSudo, name, len(commands), c.OldSudo))
		for _, command := range commands {
			leaveOut(command)
		}
	} else {
		for _, command := range commands {
			if why := c.Replaceable[name][command]; why != "" {
				refuse(skipGrant, fmt.Errorf("%w: %s may run %s, which is left out of its drop-in: %s", ErrReplaceableCommand, name, command, why))
				leaveOut(command)
			}
		}
	}
	if c.Foreign[name] && w.sudoers(name, c.SecurePath) != "" {
		refuse(revokeAll, fmt.Errorf("%w: %s", ErrForeignDropIn, name))
	}
	have, exists := c.Accounts[name]
	if !exists {
		if c.HomeTaken[name] {
			err := fmt.Errorf("%w: %s", ErrHomeExists, name)
			if why := c.HomeUnread[name]; why != nil {
				err = fmt.Errorf("%w: %s: its home could not be looked at, so it counts as there: %w", ErrHomeExists, name, why)
			}
			refuse(revokeAll, err)
		}
		return v
	}
	// Each fact of the account is judged alone, so that a failure to learn 1 of them never hides another that is known.
	if have.UID == "0" {
		refuse(revokeAll, fmt.Errorf("%w: %s", ErrRootAlias, name))
	}
	if have.Service {
		refuse(revokeAll, fmt.Errorf("%w: %s has uid %s", ErrServiceAccount, name, have.UID))
	}
	if (!have.Locked && !have.LockUnread) || have.WayIn != "" {
		refuse(revokeAll, fmt.Errorf("%w: %s (password locked: %v, other way in: %q)", ErrOwnLogin, name, have.Locked, have.WayIn))
	}
	if have.WayInUnread != nil {
		refuse(revokeAll, fmt.Errorf("%w: %s: a way in of its own could not be ruled out: %w", ErrOwnLogin, name, have.WayInUnread))
	}
	if have.Unread != nil {
		refuse(narrowOnly, fmt.Errorf("%w: %s: %w", ErrUninspected, name, have.Unread))
	}
	return v
}

// refuseGrant is why the pair cannot be granted on a host of family in state c, or nil. A pair that the applied grants
// already hold is never refused for reaching root.
func (c Current) refuseGrant(family rootgroups.Family, p rootgroups.Pair) error {
	if _, refused := rootgroups.NewlyRefusedBy(c.Applied, []rootgroups.Pair{p}, c.reaches(family)); refused {
		_, via := c.reachesRoot(family, p.Group)
		return fmt.Errorf("%w: %s joins %s%s", ErrRootGroup, p.Account, p.Group, via)
	}
	if !c.Groups[p.Group] {
		return fmt.Errorf("%w: %s wants %s", ErrNoGroup, p.Account, p.Group)
	}
	return nil
}

// reachesRoot is whether a group reaches root on a host of family in state c: it is on the family's list, has the gid of a
// group on it (Aliases), or that could not be compared (AliasGap). It is the 1 judgement of a group, for judge and for
// Seeds.
func (c Current) reachesRoot(family rootgroups.Family, group string) (reaches bool, via string) {
	switch {
	case rootgroups.Reaches(family, group):
		return true, ""
	case c.Aliases[group] != "":
		return true, ", which has the gid of " + c.Aliases[group]
	case c.AliasGap != nil:
		return true, ", and the gid of a group that reaches root could not be read here (" + c.AliasGap.Error() +
			"), so Tilism Access cannot tell whether the group has the gid of one that reaches root, and refuses every newly granted group here. " +
			"Give the role sudo commands instead, or serve the groups that reach root from local files"
	}
	return false, ""
}

// Seeds are the accounts that w puts in a group that reaches root on this host, judged as plan judges a new grant
// (reachesRoot), so that render never gives such an account a routine line under a vendor CA.
func (c Current) Seeds(w Want) []names.Seed {
	return rootgroups.SeedsBy(w.pairs(), c.reaches(w.Family))
}

func (c Current) reaches(family rootgroups.Family) func(group string) bool {
	return func(group string) bool {
		r, _ := c.reachesRoot(family, group)
		return r
	}
}
