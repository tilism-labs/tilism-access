package rootreach

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

var errUnknown = errors.New("rootreach: the account does not exist on this host")

// errHostWide marks a read for 1 account of a source that is the host's, sudo's sudoers, so that its failure counts for
// every account.
var errHostWide = errors.New("sudoers cannot be read here")

// RoleSudo is what the signed grants give each account through sudo: the commands it may run as each run-as user. A sudo
// rule that is exactly this is the role's own and no way into root, unless the run-as user reaches root itself.
type RoleSudo map[string]map[string][]string

// Env is the host that a scan looks at. Every command it runs goes through Runner, which pins its argv, under the
// context it is given, so that a caller sets the deadline that a hung directory service needs.
type Env struct {
	Runner nss.Runner
	Root   string
	// Family is the OS family of the host, from its own root-owned facts and never from a document. It must have a list of
	// root-reaching groups (rootgroups.FamilyOf), so that no group that only an unlisted family has is missed.
	Family  rootgroups.Family
	Sources platform.RootSources
}

type Result struct {
	Seeds []names.Seed
	// Dangers name each source that the scan could not read fully, and the accounts that count as reaching root for it:
	// every account for a source of the host's, and 1 for an account's own.
	Dangers []string
	// Cut is that the scan could not finish, because its deadline passed or the host's accounts could not be listed, so
	// that every account judged counts as reaching root.
	Cut bool
}

// Scan judges users, the run-as users of roles and the accounts that doas.conf runs as, and is those that reach root,
// closed over the run-as edges. A scan that cannot finish counts every account judged as reaching root and its Result is
// Cut, so the caller renders again once a scan finishes. The error is always nil.
func (e Env) Scan(ctx context.Context, users []string, roles RoleSudo) (Result, error) {
	var res Result
	var seeds []names.Seed
	var edges []names.Role
	h, listErr := e.readHost(ctx)
	if listErr != nil {
		h = &hostState{gapped: map[string]bool{}}
		h.unread("the host's accounts", listErr)
	}
	judged := h.judged(users, roles)
	res.Cut = listErr != nil
	if listErr == nil {
		seeds, edges, res.Dangers = e.judge(ctx, h, judged, roles)
		if cause := context.Cause(ctx); cause != nil {
			h.gap("deadline", fmt.Sprintf("the scan was cut short: %q", cause.Error()))
			res.Cut = true
		}
	}
	for _, gap := range h.gaps {
		res.Dangers = append(res.Dangers, gap+", so every account counts as reaching root")
		for _, u := range judged {
			seeds = append(seeds, names.Seed{Account: u, Reason: gap})
		}
	}
	for _, account := range slices.Sorted(maps.Keys(roles)) {
		edges = append(edges, names.Role{Name: account, Account: account, RunsAs: slices.Sorted(maps.Keys(roles[account]))})
	}
	reach := names.RootReaching(seeds, edges)
	for _, u := range judged {
		if why, ok := reach[u]; ok {
			res.Seeds = append(res.Seeds, names.Seed{Account: u, Reason: why})
		}
	}
	return res, nil
}

// judge gives the seeds and run-as edges of the judged accounts, and a danger line for each account whose facts cannot
// be read. It stops once ctx is done, and the caller then counts every account.
func (e Env) judge(ctx context.Context, h *hostState, judged []string, roles RoleSudo) (seeds []names.Seed, edges []names.Role, dangers []string) {
	for _, u := range judged {
		if ctx.Err() != nil {
			break
		}
		f, err := e.facts(ctx, u, roles[u], h)
		switch {
		case errors.Is(err, errUnknown):
		case errors.Is(err, errHostWide):
			h.gap("sudo -l", err.Error())
		case err != nil:
			reason := fmt.Sprintf("its own facts cannot be read here: %q", err.Error())
			seeds = append(seeds, names.Seed{Account: u, Reason: reason})
			dangers = append(dangers, fmt.Sprintf("account %s counts as reaching root, since %s", canon.Quote([]byte(u)), reason))
		default:
			if why := why(u, f); why != "" {
				seeds = append(seeds, names.Seed{Account: u, Reason: why})
			}
			edges = append(edges, doasEdges(u, f)...)
			edges = append(edges, unitEdges(u, f)...)
		}
	}
	return seeds, edges, dangers
}

type hostState struct {
	root    string
	fs      fs.FS
	facts   facts
	uids    map[string]int
	runs    []run
	seen    map[run]bool
	walked  map[target]bool
	sockets []string
	cmdPath []string
	homeOf  func(user string) string
	gidOf   func(group string) string
	getfacl func(p string) ([]byte, error)
	gaps    []string
	gapped  map[string]bool
}

type run struct {
	Path, By, As, Tree string
	Arg                bool
}

// gap records text as the danger line of source, unless source has one already: a source that many accounts fail on is
// 1 gap, and it counts for every account anyway.
func (h *hostState) gap(source, text string) {
	if !h.gapped[source] {
		h.gapped[source] = true
		h.gaps = append(h.gaps, text)
	}
}

// unread records that source, a path or a name service database, cannot be read fully. Both are quoted with their
// control characters escaped and are not clipped, since the path is the finding.
func (h *hostState) unread(source string, err error) {
	h.gap(source, fmt.Sprintf("%q cannot be read here: %q", source, err.Error()))
}

// host is the host's files under Root, through regfile so that no read waits on a pipe.
func (e Env) host() fs.FS { return regfile.FS(e.Root) }

func (e Env) nss() nss.Reader { return nss.Reader{Runner: e.Runner, Host: e.host()} }

// readHost reads what does not depend on the account. Only the list of the host's accounts is an error, since without it
// no alias of root is known; every other source that fails is a gap.
func (e Env) readHost(ctx context.Context) (*hostState, error) {
	uids, err := e.nss().UIDs(ctx)
	if err != nil {
		return nil, err
	}
	h := &hostState{root: e.Root, fs: e.host(), uids: uids, seen: map[run]bool{}, walked: map[target]bool{}, cmdPath: e.Sources.CommandPath, gapped: map[string]bool{}}
	h.homeOf = once(func(user string) string { return e.home(ctx, h, user) })
	h.gidOf = once(func(group string) string {
		gid, _, err := e.id(ctx, "group", group)
		if err != nil {
			h.unread("group", err)
		}
		return gid
	})
	facls := once(func(p string) facl {
		out, err := e.Runner.Output(runner.Cmd{Ctx: ctx, Name: "getfacl", Args: []string{"-hnq", p}})
		return facl{out, err}
	})
	h.getfacl = func(p string) ([]byte, error) { a := facls(p); return a.out, a.err }
	h.facts = facts{Family: e.Family, UID0: map[string]bool{}}
	for name, uid := range uids {
		if uid == 0 {
			h.facts.UID0[name] = true
		}
	}
	if _, listed := rootgroups.FamilyOf(string(e.Family)); !listed {
		h.gap("the OS family", fmt.Sprintf("the OS family %q has no list of groups that reach root", e.Family))
	}
	listed, gap, err := e.nss().GIDs(ctx, rootgroups.Groups(e.Family))
	if err = errors.Join(err, gap); err != nil {
		h.unread("group", err)
	}
	h.facts.ListedGIDs = listed
	if err := e.nss().Local("sudoers"); err != nil {
		h.unread("sudoers", err)
	}
	h.homeOf("root") // read before the sources, so that a passwd that fails is a gap whatever they hold
	h.readSources(e.Sources)
	h.facts.Doas = e.doasRules(ctx, h)
	e.findSockets(h)
	return h, nil
}

type facl struct {
	out []byte
	err error
}

func once[T any](f func(string) T) func(string) T {
	done := map[string]T{}
	return func(k string) T {
		v, ok := done[k]
		if !ok {
			v = f(k)
			done[k] = v
		}
		return v
	}
}

// home is the home directory of user: "/" for an account that the host does not have or whose home is not absolute, and
// a gap when passwd cannot be read or an entry does not parse. A wrong "/" for root moves where cron and %h units are
// judged.
func (e Env) home(ctx context.Context, h *hostState, user string) string {
	entry, found, err := e.nss().Getent(ctx, "passwd", user)
	if err == nil && found {
		var home string
		if _, home, err = nss.ParsePasswd(entry, user); err == nil && filepath.IsAbs(home) {
			return filepath.Clean(home)
		}
	}
	if err != nil {
		h.unread("passwd", err)
	}
	return "/"
}

func (h *hostState) judged(users []string, roles RoleSudo) []string {
	all := slices.Clone(users)
	for _, runsAs := range roles {
		all = slices.AppendSeq(all, maps.Keys(runsAs))
	}
	for _, r := range h.facts.Doas {
		all = append(all, r.as...)
	}
	for _, r := range h.runs {
		if r.As != "" {
			all = append(all, r.As)
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}

func (e Env) findSockets(h *hostState) {
	for _, s := range e.Sources.Sockets {
		if _, err := os.Lstat(filepath.Join(h.root, s)); err == nil {
			h.sockets = append(h.sockets, s)
		} else if !absent(err) {
			h.unread(s, err)
		}
	}
}

// facts reads what is the account's. A failure of sudo -l wraps errHostWide.
func (e Env) facts(ctx context.Context, user string, allowed map[string][]string, h *hostState) (facts, error) {
	f := h.facts
	f.Allowed = allowed
	var found bool
	var err error
	switch f.UID, found, err = e.id(ctx, "passwd", user); {
	case err != nil:
		return facts{}, err
	case !found:
		return facts{}, errUnknown
	}
	uid, _ := strconv.Atoi(f.UID)
	if f.Groups, err = e.nss().GroupNames(ctx, user); err != nil {
		return facts{}, err
	}
	if f.GIDs, err = e.nss().GroupIDs(ctx, user); err != nil {
		return facts{}, err
	}
	var stderr bytes.Buffer
	out, err := e.Runner.Output(runner.Cmd{Ctx: ctx, Name: "sudo", Args: []string{"-n", "-l", "-U", user}, Stderr: &stderr})
	if f.SudoL, err = sudoText(out, stderr.Bytes(), err); err != nil {
		return facts{}, fmt.Errorf("%w: %w", errHostWide, err)
	}
	if f.GroupGID, err = e.runAsGroups(ctx, f.SudoL); err != nil {
		return facts{}, err
	}
	// `sudo -g ops` runs with the group ops, so what ops can write counts for the account
	gids, err := atoi(slices.Concat(f.GIDs, slices.Collect(maps.Values(f.GroupGID))))
	if err != nil {
		return facts{}, err
	}
	f.Changes, f.RunsAs = h.changes(rootowned.Account{UID: uid, GIDs: gids, GetFACL: h.getfacl})
	return f, nil
}

// changes is the first path that root runs, or socket, that the account can change, as a reason, and the source of such
// a path for each account that a unit or crontab line runs as. A path that cannot be examined is a gap, which counts
// for every account.
func (h *hostState) changes(a rootowned.Account) (why string, runsAs map[string]string) {
	runsAs = map[string]string{}
	for _, r := range h.runs {
		if (r.As == "" && why != "") || runsAs[r.As] != "" {
			continue
		}
		problem := a.Problem
		if r.Arg {
			problem = a.ArgProblem
		}
		switch found := h.judge(problem, r.Tree, r.Path); {
		case found == "":
		case r.As != "":
			runsAs[r.As] = r.By
		default:
			why = "it can change " + canon.Quote([]byte(r.Tree+r.Path)) + ", which root runs for " + canon.Quote([]byte(r.By)) + ": " + found
		}
	}
	for _, s := range h.sockets {
		if why != "" {
			break
		}
		if found := h.judge(a.Problem, "", s); found != "" {
			why = "it can write the socket " + canon.Quote([]byte(s)) + ": " + found
		}
	}
	return why, runsAs
}

func unitEdges(user string, f facts) []names.Role {
	var edges []names.Role
	for _, as := range slices.Sorted(maps.Keys(f.RunsAs)) {
		edges = append(edges, names.Role{Name: f.RunsAs[as], Account: user, RunsAs: []string{as}})
	}
	return edges
}

// judge is problem's reason for p inside tree, or "" when there is none or the reason is that p cannot be examined,
// which is a gap.
func (h *hostState) judge(problem func(root, tree, start string) (string, bool), tree, p string) string {
	why, unread := problem(h.root, tree, p)
	if unread {
		h.unread(tree+p, errors.New(why))
		return ""
	}
	return why
}

// runAsGroups is the gid of each group that the account's sudo rules run as, and no entry for a group that the host does
// not have. ALL is not a group.
func (e Env) runAsGroups(ctx context.Context, sudoL string) (map[string]string, error) {
	gids := map[string]string{}
	for _, l := range lines(sudoL) {
		_, groups, _ := splitRunAs(strings.TrimSpace(l))
		for _, g := range groups {
			if _, done := gids[g]; done || g == "ALL" {
				continue
			}
			gid, found, err := e.id(ctx, "group", g)
			if err != nil {
				return nil, err
			}
			if found {
				gids[g] = gid
			}
		}
	}
	return gids, nil
}

func atoi(list []string) ([]int, error) {
	out := make([]int, 0, len(list))
	for _, s := range list {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("gid %q is not a number", s)
		}
		out = append(out, n)
	}
	return out, nil
}
