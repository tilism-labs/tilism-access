package calayout

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
)

// accountFileCap bounds a read of an account file. A real /etc/passwd is some tens of KiB.
const accountFileCap = 8 << 20

type Account struct {
	UID, GID uint32
	Shell    string
	// Groups holds every group that the account is in, its primary group first.
	Groups    []uint32
	SharedUID bool
}

var ErrNoAccount = errors.New("calayout: no such account")

// Lookup reads the account called name, or [ErrNoAccount]. It reads the machine's local files and not the name service, so
// that what it finds is what useradd wrote and what the unit's User= resolves.
func (l Layout) Lookup(name string) (Account, error) {
	passwd, err := localstate.ReadFile(l.Passwd, accountFileCap)
	if err != nil {
		return Account{}, fmt.Errorf("calayout: %w", err)
	}
	line, ok := entry(passwd, name)
	if !ok {
		return Account{}, fmt.Errorf("%w: %s", ErrNoAccount, name)
	}
	f := strings.Split(line, ":")
	uid, uerr := id(field(f, 2))
	gid, gerr := id(field(f, 3))
	if err := errors.Join(uerr, gerr); err != nil {
		return Account{}, fmt.Errorf("calayout: the passwd entry of %s has no uid and gid: %w", name, err)
	}
	if len(f) != 7 {
		return Account{}, fmt.Errorf("calayout: the passwd entry of %s is not 7 fields", name)
	}
	groups, err := l.groupsOf(name, gid)
	if err != nil {
		return Account{}, err
	}
	return Account{UID: uid, GID: gid, Shell: f[6], Groups: groups, SharedUID: sharesUID(passwd, uid)}, nil
}

// id reads a uid or gid. The kernel holds them in 32 bits, so a wider one is refused rather than taken for another
// account's: 4294967296 would be root.
func id(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err
}

func sharesUID(passwd []byte, uid uint32) bool {
	n := 0
	for _, line := range strings.Split(string(passwd), "\n") {
		if other, err := id(field(strings.Split(line, ":"), 2)); err == nil && other == uid {
			n++
		}
	}
	return n > 1
}

func (l Layout) groupsOf(name string, gid uint32) ([]uint32, error) {
	raw, err := localstate.ReadFile(l.Group, accountFileCap)
	if err != nil {
		return nil, fmt.Errorf("calayout: %w", err)
	}
	groups := []uint32{gid}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if n, err := id(field(f, 2)); err == nil && len(f) == 4 && slices.Contains(strings.Split(f[3], ","), name) && n != gid {
			groups = append(groups, n)
		}
	}
	return groups, nil
}

func (l Layout) GroupID(name string) (uint32, error) {
	raw, err := localstate.ReadFile(l.Group, accountFileCap)
	if err != nil {
		return 0, fmt.Errorf("calayout: %w", err)
	}
	line, ok := entry(raw, name)
	if !ok {
		return 0, fmt.Errorf("%w: group %s", ErrNoAccount, name)
	}
	n, err := id(field(strings.Split(line, ":"), 2))
	if err != nil {
		return 0, fmt.Errorf("calayout: the group entry of %s has no gid: %w", name, err)
	}
	return n, nil
}

func entry(file []byte, name string) (string, bool) {
	for _, line := range strings.Split(string(file), "\n") {
		if first, _, _ := strings.Cut(line, ":"); first == name {
			return line, true
		}
	}
	return "", false
}

func field(f []string, i int) string {
	if i < len(f) {
		return f[i]
	}
	return ""
}

// RegularUIDs is the range of uids that useradd gives regular accounts on this machine, and useradd's defaults when
// login.defs is missing.
func (l Layout) RegularUIDs() (first, last int, err error) {
	raw, err := localstate.ReadFile(l.LoginDefs, accountFileCap)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, fmt.Errorf("calayout: %w", err)
	}
	if first, last, err = linux.ParseRegularUIDs(raw); err != nil {
		return 0, 0, fmt.Errorf("calayout: %s: %w", l.LoginDefs, err)
	}
	return first, last, nil
}
