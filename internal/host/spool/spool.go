//go:build unix

package spool

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// The exact modes of the spool directories, checked on every run. The inbox is sticky, so that sync can remove only its
// own entries and never the root-owned README.
const (
	BaseMode   = 0o755
	InboxMode  = 0o1730
	OutboxMode = 0o750
	StateMode  = 0o700
)

// One run's limits on what it lists, beside wire.MaxFiles and wire.MaxRunBytes: the entries are how many it lists, and
// the walk is how many names its removals list below top-level directories.
const (
	maxEntries = 4096
	maxWalk    = 8192
)

// Layout holds the ids that the spool directories must carry: root's uid owns the base, inbox, outbox and state, sync's
// uid owns what it writes, and sync's group is the group of inbox and outbox.
type Layout struct {
	RootUID, SyncUID, SyncGID int
}

// ErrLayout means that a spool directory's type, owner or mode is not exactly as installed, so the run refuses the
// spool.
var ErrLayout = errors.New("spool directory not as installed")

type Spool struct {
	l                          Layout
	root, inbox, outbox, state int
	inboxDev                   uint64
}

// Open opens base and then its inbox, outbox and state without following a link at any step, and checks each by fstat
// for owner RootUID, its mode and, for inbox and outbox, group SyncGID. The base must be at BaseMode so that no one but
// root renames what is under it.
func Open(base string, l Layout) (*Spool, error) {
	if why := rootowned.Problem(base); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrLayout, why)
	}
	s := &Spool{l: l, root: -1, inbox: -1, outbox: -1, state: -1}
	var err error
	if s.root, _, err = s.openChecked(unix.AT_FDCWD, base, -1, BaseMode); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	for _, d := range []struct {
		fd   *int
		name string
		gid  int
		mode uint32
	}{{&s.inbox, "inbox", l.SyncGID, InboxMode}, {&s.outbox, "outbox", l.SyncGID, OutboxMode}, {&s.state, "state", -1, StateMode}} {
		if *d.fd, st, err = s.openChecked(s.root, d.name, d.gid, d.mode); err != nil {
			s.Close()
			return nil, err
		}
		if d.fd == &s.inbox {
			s.inboxDev = deviceOf(&st)
		}
	}
	return s, nil
}

// openChecked opens the directory name under parent (or a path, for parent AT_FDCWD) and requires it to be root's,
// in group gid unless that is -1, and exactly mode.
func (s *Spool) openChecked(parent int, name string, gid int, mode uint32) (int, unix.Stat_t, error) {
	return openOwned(parent, name, s.l.RootUID, gid, mode)
}

// openOwned opens the directory name under parent (or a path, for parent AT_FDCWD) and requires it to be uid's, in
// group gid unless that is -1, and exactly mode.
func openOwned(parent int, name string, uid, gid int, mode uint32) (int, unix.Stat_t, error) {
	fd, st, err := openDir(parent, name)
	if err == nil {
		if err = checkDir(st, uid, gid, mode); err != nil {
			_ = unix.Close(fd)
		}
	}
	if err != nil {
		return -1, st, fmt.Errorf("%w: %s: %w", ErrLayout, name, err)
	}
	return fd, st, nil
}

// ensureDir is openChecked for a directory that apply makes on first use. A directory it makes gets its owner and mode
// by fchown and fchmod, since the umask would otherwise decide the mode.
func (s *Spool) ensureDir(parent int, name string, gid int, mode uint32) (int, error) {
	if err := makeDir(parent, name, s.l.RootUID, gid, mode); err != nil {
		return -1, fmt.Errorf("%w: %s: %w", ErrLayout, name, err)
	}
	fd, _, err := s.openChecked(parent, name, gid, mode)
	return fd, err
}

// openOptional is openChecked for a directory that apply makes on first use: while it is missing, it returns the
// descriptor -1 and no error.
func (s *Spool) openOptional(parent int, name string, gid int, mode uint32) (int, error) {
	return openOwnedOptional(parent, name, s.l.RootUID, gid, mode)
}

func openOwnedOptional(parent int, name string, uid, gid int, mode uint32) (int, error) {
	fd, _, err := openOwned(parent, name, uid, gid, mode)
	if errors.Is(err, unix.ENOENT) {
		return -1, nil
	}
	return fd, err
}

// checkDir requires a directory owned by uid (and by group gid, unless gid is -1) whose permission bits, the sticky,
// setuid and setgid ones included, are exactly mode.
func checkDir(st unix.Stat_t, uid, gid int, mode uint32) error {
	if int(st.Uid) != uid || (gid >= 0 && int(st.Gid) != gid) {
		return fmt.Errorf("owner %d:%d, want %d:%d", st.Uid, st.Gid, uid, gid)
	}
	if got := int(st.Mode & 0o7777); got != int(mode) {
		return fmt.Errorf("mode %#o, want %#o", got, mode)
	}
	return nil
}

func (s *Spool) Close() {
	for _, fd := range []*int{&s.root, &s.inbox, &s.outbox, &s.state} {
		if *fd >= 0 {
			_ = unix.Close(*fd)
			*fd = -1
		}
	}
}

type Result struct {
	// Items are the envelopes that passed, in the order the directory listed them, which means no order. Ordering
	// comes from verified content.
	Items   []wire.Envelope
	Refused map[Reason]int
	Unread  int
	Left    int
	More    bool
}

const (
	readmeName      = "README"
	readmeInodeName = "readme-inode"
)

// PolicyPrefix starts the name of each inbox file that only the policy pass reads, and RequestPrefix each that only the
// request pass reads; only [SyncSide.Deliver] writes a prefix. Each pass has its own budget, so no file of 1 pass spends
// another's, while the 3 passes share the listing's cap of entries.
const (
	PolicyPrefix  = "policy-"
	RequestPrefix = "request-"
)

// prefixOf is the name prefix of the pass that reads files of kind k, and "" for the first pass's kinds. It is the 1 place
// that maps a kind to its pass.
func prefixOf(k wire.Kind) string {
	switch {
	case k.InPolicyPass():
		return PolicyPrefix
	case k.InRequestPass():
		return RequestPrefix
	}
	return ""
}

// namePrefix picks the pass that reads an inbox name, "" being the first pass's. Only the exact names [JoinHandleName]
// and [JoinAnswerName] give [JoinPrefix], which picks no pass, so that no run reads or removes a join's file while join
// waits for it.
func namePrefix(name string) string {
	if name == JoinHandleName || name == JoinAnswerName {
		return JoinPrefix
	}
	for _, p := range []string{PolicyPrefix, RequestPrefix} {
		if strings.HasPrefix(name, p) {
			return p
		}
	}
	return ""
}

// Drain is the first pass: it reads every entry that starts with neither prefix, removes every entry it read whatever
// the verdict, and drops each envelope whose build is not build or whose kind only another pass takes. A file is
// unlinked before anything parses it, so that a file that crashes apply is read at most once. A file that could not be
// unlinked is not parsed at all.
func (s *Spool) Drain(build string) (Result, error) {
	return s.drain(firstPass, build, limits{wire.MaxFiles, wire.MaxRunBytes, maxEntries, maxWalk})
}

// DrainPolicy is the second pass, by [Spool.Drain]'s rules over the entries that start with [PolicyPrefix], with its
// own budget of 2 policy files, 1 marker and [wire.PolicyRunBytes]. Over that budget it refuses every file of the
// overfull kind, so nothing is chosen by directory order. When it removed a file unread or the listing was cut at its
// cap, it refuses every file it read.
func (s *Spool) DrainPolicy(build string) (Result, error) {
	r, err := s.drain(policyPass, build, limits{wire.PolicyFiles + wire.MaxMarkers, wire.PolicyRunBytes, maxEntries, maxWalk})
	if err != nil {
		return r, err
	}
	refuseExcessPolicy(&r)
	return r, nil
}

// DrainRequests is the third pass, by [Spool.Drain]'s rules over the entries that start with [RequestPrefix], with its
// own budget of [wire.RequestFiles] files and [wire.RequestRunBytes], each read to at most [wire.RequestCap]. Over either
// limit the rest are removed unread and counted as Unread, and no item is refused, because each request is judged on its
// own.
func (s *Spool) DrainRequests(build string) (Result, error) {
	return s.drain(requestPass, build, limits{wire.RequestFiles, wire.RequestRunBytes, maxEntries, maxWalk})
}

// DropPolicyInbox removes, unread, every inbox entry that starts with [PolicyPrefix] and makes the removal durable. It is
// an error when an entry could not be removed or the listing was cut, since a marker that stays would be taken as an answer
// to a policy that the host no longer follows.
func (s *Spool) DropPolicyInbox() error {
	names, more, err := listNames(s.inbox, maxEntries)
	if err != nil {
		return err
	}
	walk, left := maxWalk, 0
	for _, name := range names {
		if strings.HasPrefix(name, PolicyPrefix) && !removeTree(s.inbox, name, s.inboxDev, 0, &walk) {
			left++
		}
	}
	switch {
	case left > 0:
		return fmt.Errorf("spool: %d policy entries of the inbox could not be removed", left)
	case more:
		return errors.New("spool: the inbox holds more entries than 1 listing, so its policy entries may not all be removed")
	}
	return syncDirFD(s.inbox, "inbox")
}

// refuseExcessPolicy drops every item of r when the pass removed a file unread or the listing was cut (r.More), and
// otherwise every policy file when there are more than [wire.PolicyFiles] or 2 share a version, and every marker when
// there is more than 1. Each is counted as a kind refusal.
func refuseExcessPolicy(r *Result) {
	if r.Unread > 0 || r.More {
		for range r.Items {
			r.Refused[RefusedKind]++
		}
		r.Items = nil
		return
	}
	var policies, markers int
	versions := map[uint64]bool{}
	repeated := false
	for _, e := range r.Items {
		if e.Kind == wire.KindMarker {
			markers++
		} else {
			policies++
			repeated = repeated || versions[e.Version]
			versions[e.Version] = true
		}
	}
	r.Items = slices.DeleteFunc(r.Items, func(e wire.Envelope) bool {
		drop := (e.Kind == wire.KindPolicy && (policies > wire.PolicyFiles || repeated)) || (e.Kind == wire.KindMarker && markers > wire.MaxMarkers)
		if drop {
			r.Refused[RefusedKind]++
		}
		return drop
	})
}

type limits struct{ files, bytes, entries, walk int }

// pass is what 1 drain reads: the names that start with prefix ("" for the names that start with no prefix), and it never
// stats, reads or removes any other name.
type pass struct {
	prefix string
	cap    int
}

var (
	firstPass   = pass{prefix: "", cap: wire.GrantsCap}
	policyPass  = pass{prefix: PolicyPrefix, cap: wire.PolicyCap}
	requestPass = pass{prefix: RequestPrefix, cap: wire.RequestCap}
)

func (s *Spool) drain(p pass, build string, lim limits) (Result, error) {
	r := Result{Refused: map[Reason]int{}}
	if build == "" || len(build) > wire.MaxBuild {
		return r, fmt.Errorf("spool: apply's build ID is %d bytes, not 1 to %d", len(build), wire.MaxBuild)
	}
	names, more, err := listNames(s.inbox, lim.entries)
	if err != nil {
		return r, err
	}
	r.More = more
	readme := s.readmeInode()
	var raws [][]byte
	budget, nread := lim.bytes, 0
	for _, name := range names {
		if namePrefix(name) != p.prefix {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(s.inbox, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				r.Left++
			}
			continue
		}
		if isReadme(name, st, s.l.RootUID, readme) {
			continue
		}
		if deviceOf(&st) != s.inboxDev {
			r.Refused[RefusedMount]++
			r.Left++
			continue
		}
		// Only a regular file is opened, so that a device or a FIFO is never touched. The checks on the open file back
		// this up against a swap between the stat and the open.
		var b []byte
		got := false
		switch typ := st.Mode & unix.S_IFMT; {
		case typ == unix.S_IFLNK:
			r.Refused[RefusedSymlink]++
		case typ != unix.S_IFREG:
			r.Refused[RefusedType]++
		case st.Size > int64(p.cap):
			r.Refused[RefusedSize]++
		case nread >= lim.files || st.Size > int64(budget):
			r.Unread++
		default:
			var err error
			var why Reason
			switch b, err = readRegular(s.inbox, name, s.l.SyncUID, int64(min(p.cap, budget))); {
			case errors.As(err, &why):
				r.Refused[why]++
			case err != nil:
				r.Refused[RefusedRead]++
			default:
				budget -= len(b)
				nread++
				got = true
			}
		}
		if !removeTree(s.inbox, name, s.inboxDev, 0, &lim.walk) {
			r.Left++
		} else if got {
			raws = append(raws, b)
		}
	}
	for i, b := range raws {
		e, err := wire.Parse(b)
		raws[i] = nil
		switch {
		case err != nil:
			r.Refused[RefusedEnvelope]++
		case prefixOf(e.Kind) != p.prefix:
			r.Refused[RefusedKind]++
		case e.Build != build:
			r.Refused[RefusedBuild]++
		default:
			r.Items = append(r.Items, e)
		}
	}
	return r, nil
}

// isReadme is whether the entry is the README that install wrote: named README, owned by root, and with the recorded
// inode when there is one. Every other name is not, because a hard link to the README (which FreeBSD lets sync make)
// carries root's uid and the same inode.
func isReadme(name string, st unix.Stat_t, rootUID int, recorded [2]uint64) bool {
	return name == readmeName && int(st.Uid) == rootUID && (recorded == [2]uint64{} || recorded == [2]uint64{deviceOf(&st), st.Ino})
}

func (s *Spool) readmeInode() [2]uint64 {
	b, err := readRegular(s.state, readmeInodeName, s.l.RootUID, 64)
	f := strings.Fields(string(b))
	if err != nil || len(f) != 2 {
		return [2]uint64{}
	}
	dev, err1 := strconv.ParseUint(f[0], 10, 64)
	ino, err2 := strconv.ParseUint(f[1], 10, 64)
	if err1 != nil || err2 != nil {
		return [2]uint64{}
	}
	return [2]uint64{dev, ino}
}
