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
	UID, GID int
	Shell    string
	// Groups holds every group that the account is in, its primary group first.
	Groups    []int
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
	uid, uerr := strconv.Atoi(field(f, 2))
	gid, gerr := strconv.Atoi(field(f, 3))
	if len(f) != 7 || uerr != nil || gerr != nil || uid < 0 || gid < 0 {
		return Account{}, fmt.Errorf("calayout: the passwd entry of %s is not 7 fields with a uid and a gid", name)
	}
	groups, err := l.groupsOf(name, gid)
	if err != nil {
		return Account{}, err
	}
	return Account{UID: uid, GID: gid, Shell: f[6], Groups: groups, SharedUID: sharesUID(passwd, uid)}, nil
}

func sharesUID(passwd []byte, uid int) bool {
	n := 0
	for _, line := range strings.Split(string(passwd), "\n") {
		if id, err := strconv.Atoi(field(strings.Split(line, ":"), 2)); err == nil && id == uid {
			n++
		}
	}
	return n > 1
}

func (l Layout) groupsOf(name string, gid int) ([]int, error) {
	raw, err := localstate.ReadFile(l.Group, accountFileCap)
	if err != nil {
		return nil, fmt.Errorf("calayout: %w", err)
	}
	groups := []int{gid}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if id, err := strconv.Atoi(field(f, 2)); err == nil && len(f) == 4 && slices.Contains(strings.Split(f[3], ","), name) && id != gid {
			groups = append(groups, id)
		}
	}
	return groups, nil
}

func (l Layout) GroupID(name string) (int, error) {
	raw, err := localstate.ReadFile(l.Group, accountFileCap)
	if err != nil {
		return 0, fmt.Errorf("calayout: %w", err)
	}
	line, ok := entry(raw, name)
	if !ok {
		return 0, fmt.Errorf("%w: group %s", ErrNoAccount, name)
	}
	id, err := strconv.Atoi(field(strings.Split(line, ":"), 2))
	if err != nil || id < 0 {
		return 0, fmt.Errorf("calayout: the group entry of %s has no gid", name)
	}
	return id, nil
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
