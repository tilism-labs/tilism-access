package accounts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
)

// inspect reads onto a the ways in that an existing account has of its own. Every check runs whatever an earlier one found
// or failed on, so that a way in is never hidden by a failure. A failure of a host check is returned, and one of the
// account's own files is its WayInUnread, since the holder can cause it.
func (e Env) inspect(ctx context.Context, a *Account, name, home string, s survey) error {
	var hostFailures, ownFailures []error
	found := func(wayIn string, err error, failures *[]error) {
		if a.WayIn == "" {
			a.WayIn = wayIn
		}
		if err != nil {
			*failures = append(*failures, err)
		}
	}
	var wayIn string
	var err error
	a.Locked, err = e.locked(s, name)
	a.LockUnread = err != nil
	hostFailures = append(hostFailures, err)
	settings, sshdErr := e.askSSHD(ctx, name)
	if sshdErr != nil {
		hostFailures = append(hostFailures, sshdErr)
	} else {
		wayIn, err = e.hostWayIn(settings)
		found(wayIn, err, &hostFailures)
	}
	found(s.matchWayIn, s.matchErr, &hostFailures)
	if path.IsAbs(home) {
		patterns := defaultKeyFiles
		if sshdErr == nil {
			patterns = strings.Fields(settings["authorizedkeysfile"])
		}
		var ownErr, hostErr error
		wayIn, ownErr, hostErr = e.keyFileWayIn(patterns, name, a.UID, home)
		found(wayIn, ownErr, &ownFailures)
		hostFailures = append(hostFailures, hostErr)
		wayIn, err = e.homeLogins(home)
		found(wayIn, err, &ownFailures)
	} else {
		ownFailures = append(ownFailures, fmt.Errorf("home %q of %s is not an absolute path, so its key files cannot be looked for", home, name))
	}
	a.WayInUnread = errors.Join(ownFailures...)
	return errors.Join(hostFailures...)
}

// homeLogins is the first of the files in home that log in as the account without sshd's authorized_keys: .k5login,
// .shosts and .rhosts. Lstat is used so that a link counts, and the content is not read, because any of them is a way
// in that tilism did not make.
func (e Env) homeLogins(home string) (string, error) {
	return e.firstPresent(path.Join(home, ".k5login"), path.Join(home, ".shosts"), path.Join(home, ".rhosts"))
}

// hostEquivFiles are the system-wide files of host-based authentication. Any account but root that a host named in one
// trusts can be logged in as, with no file of its own.
var hostEquivFiles = []string{"/etc/hosts.equiv", "/etc/ssh/shosts.equiv"}

// firstPresent is the first of paths that has something there, and every failure to look, joined. A failure on 1 path
// does not stop the look at the others.
func (e Env) firstPresent(paths ...string) (first string, err error) {
	var failures []error
	for _, p := range paths {
		found, presentErr := e.present(p)
		if presentErr != nil {
			failures = append(failures, presentErr)
		}
		if first == "" {
			first = found
		}
	}
	return first, errors.Join(failures...)
}

// present is p when something is there, a dangling link included, and "" when not.
func (e Env) present(p string) (string, error) {
	_, err := fs.Lstat(e.Host, strings.TrimPrefix(p, "/"))
	switch {
	case err == nil:
		return p, nil
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	}
	return "", err
}

// passwordFields is the password field of each account of the password file. The first line of an account counts, as
// for getspnam.
func (e Env) passwordFields() (map[string]string, error) {
	file := e.Platform.PasswordFile()
	text, err := fs.ReadFile(e.Host, strings.TrimPrefix(file, "/"))
	if err != nil {
		return nil, fmt.Errorf("the password file %s cannot be read: %w", file, err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(text), "\n") {
		f := strings.Split(line, ":")
		if _, seen := fields[f[0]]; !seen && len(f) >= 2 {
			fields[f[0]] = f[1]
		}
	}
	return fields, nil
}

// passwordLocks is, for each account of the password file, whether its password field starts with "*" or "!" and so
// cannot match any password.
func (e Env) passwordLocks() (map[string]bool, error) {
	fields, err := e.passwordFields()
	if err != nil {
		return nil, err
	}
	locks := make(map[string]bool, len(fields))
	for name, field := range fields {
		locks[name] = strings.HasPrefix(field, "*") || strings.HasPrefix(field, "!")
	}
	return locks, nil
}

// locked is whether the account's password is locked. An account with no line in the password file, or an unreadable
// file, is an error, since what cannot be read is not known to be locked.
func (e Env) locked(s survey, name string) (bool, error) {
	if s.locksErr != nil {
		return false, s.locksErr
	}
	locked, ok := s.locks[name]
	if !ok {
		return false, fmt.Errorf("%s has no line for %s, so whether its password is locked is not known", e.Platform.PasswordFile(), name)
	}
	return locked, nil
}

// askSSHD is the login keywords that sshd would apply to a connection of the account, from `sshd -T` for this user, so
// that a Match block, an include or a drop-in applies as sshd reads it.
func (e Env) askSSHD(ctx context.Context, name string) (map[string]string, error) {
	out, err := e.tool().Output(runner.Cmd{Ctx: ctx, Name: "sshd", Args: []string{"-T", "-f", e.Platform.Profile().SSHDConfig, "-C", "user=" + name + ",host=localhost,addr=127.0.0.1"}})
	if err != nil {
		return nil, fmt.Errorf("sshd -T for %s: %w", name, err)
	}
	settings, err := sshdSettings(out)
	if err != nil {
		return nil, fmt.Errorf("sshd -T for %s: %w", name, err)
	}
	return settings, nil
}

// hostWayIn is the first of the settings, other than the key files, that lets somebody other than apply log in as the
// account, or "" for none. The value of a command or a CA is not part of the answer, since a command line can hold a
// secret.
func (e Env) hostWayIn(settings map[string]string) (wayIn string, err error) {
	var failures []error
	for _, k := range loginKeywords {
		value := settings[k.name]
		var way string
		switch {
		case k.off == "":
			continue
		case k.name == "hostbasedauthentication" && value == "yes":
			var failure error
			way, failure = e.firstPresent(hostEquivFiles...)
			failures = append(failures, failure)
		case value != "" && !e.off(k, value):
			way = "sshd sets " + k.name
		}
		if wayIn == "" {
			wayIn = way
		}
	}
	return wayIn, errors.Join(failures...)
}

// defaultKeyFiles are sshd's own default AuthorizedKeysFile, used when `sshd -T` cannot say what the patterns are.
var defaultKeyFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// keyFileWayIn is the first AuthorizedKeysFile pattern that names a non-empty file other than apply's own key file, or ""
// for none. Failures are split by who can cause them: own are those that the account's holder can (see controls), and
// host are the rest.
func (e Env) keyFileWayIn(patterns []string, name, uid, home string) (wayIn string, own, host error) {
	var ownFailures, hostFailures []error
	for _, pattern := range patterns {
		if e.keyFileOff(pattern, name, uid, home) {
			continue
		}
		p := expandKeyFile(pattern, name, uid, home)
		fi, statErr := fs.Lstat(e.Host, strings.TrimPrefix(p, "/"))
		switch {
		case errors.Is(statErr, fs.ErrNotExist):
		case statErr != nil && e.controls(p, home):
			ownFailures = append(ownFailures, statErr)
		case statErr != nil:
			hostFailures = append(hostFailures, statErr)
		case fi.Mode().IsRegular() && fi.Size() == 0:
		case wayIn == "":
			wayIn = p
		}
	}
	return wayIn, errors.Join(ownFailures...), errors.Join(hostFailures...)
}

// controls is whether the account's holder can make a look at p fail: p is in the account's home, or a directory on the
// way to it is one that someone other than root can replace. It decides by the path, because a mount that the holder
// controls can fail with any errno, and a directory that cannot be looked at counts as the account's.
func (e Env) controls(p, home string) bool {
	home = path.Clean(home)
	for d := p; ; d = path.Dir(d) {
		if d == home {
			return true
		}
		if d != p {
			rel := strings.TrimPrefix(d, "/")
			if rel == "" {
				rel = "."
			}
			fi, err := fs.Stat(e.Host, rel)
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case err != nil, rootowned.Replaceable(fi):
				return true
			}
		}
		if d == "/" {
			return false
		}
	}
}

func expandKeyFile(pattern, name, uid, home string) string {
	p := strings.NewReplacer("%%", "%", "%h", home, "%u", name, "%U", uid).Replace(pattern)
	if !path.IsAbs(p) {
		p = path.Join(home, p)
	}
	return path.Clean(p)
}

// keyFileOff is whether an AuthorizedKeysFile pattern gives no way in: "none", or apply's own key file for the account.
func (e Env) keyFileOff(pattern, name, uid, home string) bool {
	return pattern == "none" || (e.KeysDir != "" && expandKeyFile(pattern, name, uid, home) == path.Join(e.KeysDir, name))
}

// off is whether value, the argument of k in `sshd -T` or in a Match line, gives no way in, and hostWayIn and matchWayIn
// share it. A pattern with `%%` is never off, because sshd reads it as a literal `%`, and an empty value is never off,
// because what it means is not known.
func (e Env) off(k loginKeyword, value string) bool {
	if k.off != "" {
		return strings.EqualFold(value, k.off)
	}
	patterns := strings.Fields(value)
	return len(patterns) > 0 && !slices.ContainsFunc(patterns, func(p string) bool {
		return strings.Contains(p, "%%") || !e.keyFileOff(p, "%u", "%U", "%h")
	})
}

// sshdSettings is the value of each of loginKeywords that `sshd -T` prints. A missing key file list means the output is
// not what it should be, since sshd always prints it, while another missing keyword is off, since sshd prints it only
// when it is set.
func sshdSettings(out []byte) (map[string]string, error) {
	settings := map[string]string{}
	for key, values := range sshdconf.Settings(out) {
		if isLoginKeyword(key) {
			settings[key] = strings.Join(values, " ")
		}
	}
	if _, ok := settings["authorizedkeysfile"]; !ok {
		return nil, errors.New("no authorizedkeysfile line in the output")
	}
	return settings, nil
}
