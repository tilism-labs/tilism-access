// Package nss reads the host's account and group databases through getent and id, so that an account or group that a
// directory serves is seen like a local one. A lookup that finds nothing is absent only when every source is local,
// since glibc's getent also exits 2 when an LDAP or sssd source is down.
package nss

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// ErrRead is a lookup that found nothing on a host whose name service for that database is not local, so absence cannot
// be told from a source that could not answer.
var ErrRead = errors.New("nss: the host's name service may have more sources than it could answer")

// ErrUnprinted is a getent run that exited 0 and printed fewer entries than it had keys. glibc's getent does this when
// putpwent cannot write an entry, such as one with a colon in the home or shell field.
var ErrUnprinted = errors.New("nss: getent found a key and printed no entry for it")

const nsswitchConf = "etc/nsswitch.conf"

const compatBlanks = " \t\n\v\f\r"

// localSources are the nsswitch.conf sources that a local file answers. "compat" is not one, because of its NIS "+"
// lines, which localCompat judges.
var localSources = []string{"files", "systemd"}

// unlistedSource is the local source whose accounts resolve by name but need not all be listed: systemd's userdb may
// refuse to enumerate, so `getent passwd` can lack accounts that a lookup finds.
const unlistedSource = "systemd"

// machinedUserDB is the varlink socket of systemd-machined's userdb service, which refuses an enumeration of users that
// persist with their machines. A systemd source is unlisted only while this socket is there.
const machinedUserDB = "run/systemd/userdb/io.systemd.Machine"

type Runner interface {
	Output(runner.Cmd) ([]byte, error)
}

// Reader asks the host. Host is the host's files rooted at "/": os.DirFS("/") in production.
type Reader struct {
	Runner Runner
	Host   fs.FS
}

// Getent is the entry of key in db, and found false when the database has none. Only exit status 2 with local sources is
// none, and any other failure is an error, because no account may be created on a guess.
func (r Reader) Getent(ctx context.Context, db, key string) (entry string, found bool, err error) {
	out, absent, err := r.getent(ctx, "getent "+db+" "+key, db, key)
	if err != nil || absent {
		return "", false, err
	}
	return strings.TrimSpace(string(out)), true, nil
}

// Lookup is the entries of db that keys name, in getent's order, from 1 getent run for each runner.MaxGetentKeys of them.
// A missing key with sources that are not all local makes the run ErrRead, and a run that exited 0 but printed fewer
// entries is ErrUnprinted, both returned with the entries that were read. Any other failure returns no entries.
func (r Reader) Lookup(ctx context.Context, db string, keys []string) ([]string, error) {
	var entries []string
	var gap error
	for batch := range slices.Chunk(keys, runner.MaxGetentKeys) {
		out, absent, err := r.getent(ctx, fmt.Sprintf("getent %s of %d keys", db, len(batch)), db, batch...)
		switch {
		case errors.Is(err, ErrRead):
			gap = cmp.Or(gap, err)
		case err != nil:
			return nil, err
		}
		printed := 0
		for line := range strings.SplitSeq(string(out), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				entries = append(entries, line)
				printed++
			}
		}
		if err == nil && !absent && printed < len(batch) {
			gap = cmp.Or(gap, ErrUnprinted)
		}
	}
	return entries, gap
}

// getent runs getent on db and keys, and absent is an exit status of 2 with local sources. An exit status of 2 that
// Local cannot call absent returns what getent printed, the entries of the keys it found, with the error.
func (r Reader) getent(ctx context.Context, what, db string, keys ...string) (out []byte, absent bool, err error) {
	out, err = r.Runner.Output(runner.Cmd{Ctx: ctx, Name: "getent", Args: append([]string{db}, keys...)})
	if code, ok := runner.ExitCode(err); ok && code == 2 {
		if err := r.Local(db); err != nil {
			return out, false, fmt.Errorf("%s: %w", what, err)
		}
		return out, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", what, err)
	}
	return out, false, nil
}

// Entries are the lines of db that the host has: what `getent db` lists, which a directory with enumeration off leaves
// short, and then the lines of the local file etc/<db>. A getent that fails, or whose output passes runner's cap, is an
// error, because a short list could miss an account.
func (r Reader) Entries(ctx context.Context, db string) ([]string, error) {
	out, err := r.Runner.Output(runner.Cmd{Ctx: ctx, Name: "getent", Args: []string{db}})
	if err != nil {
		return nil, fmt.Errorf("getent %s: %w", db, err)
	}
	lines := strings.Split(string(out), "\n")
	local, err := fs.ReadFile(r.Host, "etc/"+db)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return append(lines, strings.Split(string(local), "\n")...), nil
}

// UIDs is the uid of each account that Entries lists for passwd. A name that 2 lines give is uid 0 when either says so,
// so an alias of root is never lost.
func (r Reader) UIDs(ctx context.Context) (map[string]int, error) {
	lines, err := r.Entries(ctx, "passwd")
	if err != nil {
		return nil, err
	}
	uids := map[string]int{}
	for _, l := range lines {
		name, _, _ := strings.Cut(l, ":")
		uid, _, err := ParsePasswd(l, name)
		if _, seen := uids[name]; err == nil && (!seen || uid == 0) {
			uids[name] = uid
		}
	}
	return uids, nil
}

// Accounts are the names of the accounts that UIDs lists, in ascending order, and unlisted true when a source of passwd may
// hold accounts that getent does not list. That is systemd while machined's userdb service is there, and a source that is not
// local, which gives no names.
func (r Reader) Accounts(ctx context.Context) (accounts []string, unlisted bool, err error) {
	switch err := r.Local("passwd"); {
	case errors.Is(err, ErrRead):
		return nil, true, nil
	case err != nil:
		return nil, false, err
	}
	conf, err := r.nsswitch()
	if err != nil {
		return nil, false, err
	}
	uids, err := r.UIDs(ctx)
	if err != nil {
		return nil, false, err
	}
	return slices.Sorted(maps.Keys(uids)), slices.Contains(sources(conf, "passwd"), unlistedSource) && r.machined(), nil
}

// machined is whether systemd-machined's userdb service may answer for passwd here: its socket is there, or a stat of it
// failed with anything but not-found.
func (r Reader) machined() bool {
	_, err := fs.Stat(r.Host, machinedUserDB)
	return !errors.Is(err, fs.ErrNotExist)
}

// ParsePasswd is the uid and the home directory of the passwd entry of name. An entry that is not 7 fields of that
// account, or whose uid is not a number, is an error.
func ParsePasswd(entry, name string) (uid int, home string, err error) {
	f := strings.Split(entry, ":")
	if len(f) != 7 || f[0] != name {
		return 0, "", fmt.Errorf("getent passwd %s: not a passwd entry for the account", name)
	}
	uid, err = strconv.Atoi(f[2])
	if err != nil || uid < 0 {
		return 0, "", fmt.Errorf("getent passwd %s: uid %q is not a number", name, f[2])
	}
	return uid, f[5], nil
}

// GroupNames are the names of every group that user is in, the primary one included.
func (r Reader) GroupNames(ctx context.Context, user string) ([]string, error) {
	return r.id(ctx, "-nG", user)
}

func (r Reader) GroupIDs(ctx context.Context, user string) ([]string, error) {
	return r.id(ctx, "-G", user)
}

func (r Reader) id(ctx context.Context, flag, user string) ([]string, error) {
	out, err := r.Runner.Output(runner.Cmd{Ctx: ctx, Name: "id", Args: []string{flag, user}})
	if err != nil {
		return nil, fmt.Errorf("id %s %s: %w", flag, user, err)
	}
	return strings.Fields(string(out)), nil
}

// GIDs is the name, of the groups given, that has each gid, for the groups that the host has. The first lookup that is
// ErrRead or entry that does not parse is not an error but the gap, which a caller treats as every group possibly having
// one of the gids. Any other getent failure is an error.
func (r Reader) GIDs(ctx context.Context, groups []string) (gids map[string]string, gap, err error) {
	gids = map[string]string{}
	for _, g := range groups {
		entry, found, err := r.Getent(ctx, "group", g)
		if errors.Is(err, ErrRead) {
			if gap == nil {
				gap = err
			}
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !found {
			continue
		}
		gid, err := GroupGID(entry)
		if err != nil {
			if gap == nil {
				gap = fmt.Errorf("the entry of %s: %w", g, err)
			}
			continue
		}
		gids[gid] = g
	}
	return gids, gap, nil
}

// LocalMember is whether a line of the local file etc/group for group lists account as a member, which says whether a
// supplementary membership is still there where the name service cannot answer. A file that cannot be read, and a line
// for group that is not a group entry, are an error.
func (r Reader) LocalMember(group, account string) (bool, error) {
	text, err := fs.ReadFile(r.Host, "etc/group")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(text), "\n") {
		f := strings.Split(strings.TrimLeft(line, compatBlanks), ":")
		switch {
		case f[0] != group:
		case len(f) != 4:
			return false, fmt.Errorf("/etc/group: the line of %s is not a group entry", group)
		case slices.ContainsFunc(strings.Split(f[3], ","), func(m string) bool { return strings.TrimSpace(m) == account }):
			return true, nil
		}
	}
	return false, nil
}

// LocalGID is the gid of the first line of the local file etc/group for group, and found false where there is none. It
// says nothing of a directory group of that name, which has another gid, so the gid that `id -G` prints for a member can
// be compared with it.
func (r Reader) LocalGID(group string) (gid string, found bool, err error) {
	line, found, err := r.localLine("group", group)
	if err != nil || !found {
		return "", false, err
	}
	if gid, err = GroupGID(line); err != nil {
		return "", false, fmt.Errorf("/etc/group: the line of %s: %w", group, err)
	}
	return gid, true, nil
}

// LocalPasswd is the first line of the local file etc/passwd for account, and found false where there is none. A line
// there is an account of the host's own, whatever a directory serves.
func (r Reader) LocalPasswd(account string) (entry string, found bool, err error) {
	return r.localLine("passwd", account)
}

// localLine is the first line of etc/db whose first field is key, with the blanks that glibc skips taken off; found is
// false where there is no such line or no file.
func (r Reader) localLine(db, key string) (line string, found bool, err error) {
	text, err := fs.ReadFile(r.Host, "etc/"+db)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	for line := range strings.SplitSeq(string(text), "\n") {
		line = strings.TrimLeft(line, compatBlanks)
		if name, _, _ := strings.Cut(line, ":"); name == key {
			return line, true, nil
		}
	}
	return "", false, nil
}

func GroupGID(entry string) (string, error) {
	f := strings.Split(entry, ":")
	if len(f) != 4 {
		return "", fmt.Errorf("getent group: %q is not a group entry", entry)
	}
	gid, err := strconv.Atoi(f[2])
	if err != nil || gid < 0 {
		return "", fmt.Errorf("getent group %s: gid %q is not a number", f[0], f[2])
	}
	return strconv.Itoa(gid), nil
}

// Local is nil when every source that the host's nsswitch.conf names for db is local. A host with no nsswitch.conf or
// no line for db is local, and a "compat" line is local only when localCompat says so.
func (r Reader) Local(db string) error {
	conf, err := r.nsswitch()
	if err != nil {
		return err
	}
	for _, s := range sources(conf, db) {
		switch {
		case s == "compat":
			if err := r.localCompat(conf, db); err != nil {
				return err
			}
		case !slices.Contains(localSources, s):
			return fmt.Errorf("%w: %s is served by %q", ErrRead, db, s)
		}
	}
	return nil
}

// nsswitch is the text of the host's nsswitch.conf, and empty for a host that has none.
func (r Reader) nsswitch() (string, error) {
	text, err := fs.ReadFile(r.Host, nsswitchConf)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(text), err
}

// localCompat is nil when db's "compat" source reads local files alone. A "-" line is never local, a "+" line is local
// only when each source of `<db>_compat` is files, and a file with neither line is local.
func (r Reader) localCompat(conf, db string) error {
	file := "etc/" + db
	text, err := fs.ReadFile(r.Host, file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var plus bool
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimLeft(line, compatBlanks)
		switch {
		case strings.HasPrefix(line, "-"):
			return fmt.Errorf("%w: %s is served by compat, and /%s has a - line, which hides a name from every source", ErrRead, db, file)
		case strings.HasPrefix(line, "+"):
			plus = true
		}
	}
	if !plus {
		return nil
	}
	list := sources(conf, db+"_compat")
	if len(list) == 0 {
		return fmt.Errorf("%w: /%s has a + line, and %s_compat has no line, which glibc reads as nis", ErrRead, file, db)
	}
	for _, s := range list {
		if s != "files" {
			return fmt.Errorf("%w: /%s has a + line, and %s_compat is served by %q", ErrRead, file, db, s)
		}
	}
	return nil
}

// sources are the sources that nsswitch.conf names for db, without actions such as [NOTFOUND=return].
func sources(conf, db string) []string {
	var list []string
	for _, line := range strings.Split(conf, "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != db {
			continue
		}
		for _, s := range strings.Fields(rest) {
			if !strings.ContainsAny(s, "[]") {
				list = append(list, s)
			}
		}
	}
	return list
}
