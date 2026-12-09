package enrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	hostKeyCommand = "cat /etc/ssh/ssh_host_ed25519_key.pub"
	deadline       = 30 * time.Second
	maxKeyOutput   = 4 << 10
	maxConfigDump  = 64 << 10
	maxStderr      = 4 << 10
	maxLearnedFile = 4 << 10
	defaultSSHPort = 22
	maxPort        = 65535

	// krlListingScript tests whether the host's ssh-keygen can list a key revocation list and reads no version, since a
	// distribution backports. On 8.2 the command exits 0 and prints nothing, so it passes only when ssh-keygen exits 0 and its
	// output holds the header, and it ends with [krlRefusedStatus] when the listing is missing. It holds no single quote,
	// newline or `!`, so the login shell passes it to sh as 1 word.
	krlListingScript = `d=$(mktemp -d) || exit 4; s=5; ` +
		`if ssh-keygen -q -k -f "$d/krl" >/dev/null 2>&1; then ` +
		`if o=$(ssh-keygen -Q -l -f "$d/krl" 2>/dev/null); then case $o in *"# KRL version "*) s=0;; *) s=3;; esac; else s=3; fi; fi; ` +
		`rm -rf "$d"; exit $s`
	krlListingCommand = "sh -c '" + krlListingScript + "'"
	// krlRefusedStatus is the exit status of [krlListingScript] that says the host cannot list a KRL. No other end of the
	// script has it.
	krlRefusedStatus = 3
)

// Refusals of [Probe]. A refusal of the host's key also wraps [hosts.ErrNotEd25519].
var (
	// ErrBadTarget is a target that is not a reach of a policy host ([policydoc.ValidReach]), which covers every target that
	// ssh could read as an option or split another way than the policy does.
	ErrBadTarget   = errors.New("enrol: the target is not user@host with a host name or an address")
	ErrKeyMismatch = errors.New("enrol: the host printed another key than the one it presented")
	ErrPort        = errors.New("enrol: the port is not one that ssh can connect to")
	// ErrNoLogin is a host that did not let the owner's ssh in once its presented key was pinned. Its text holds ssh's
	// first line of complaint, which tells a refused login from a refused host key.
	ErrNoLogin = errors.New("enrol: could not log in to the host")
	// ErrSearch is a known_hosts file of the owner's that ssh-keygen could not search, which is never read as a file with no
	// entry.
	ErrSearch = errors.New("enrol: ssh-keygen could not search a known_hosts file")
	// ErrScratch is a scratch directory whose name ssh's option parser would not read as 1 file.
	ErrScratch = errors.New("enrol: the scratch directory has a character that ssh would split or expand in a file name")
	// ErrNoKRLListing is a host whose ssh-keygen cannot list a key revocation list, so that apply could not check a revocation
	// by certificate ID there. Its text is [hostanswer.NoKRLListing], which generation.ErrNoKRLListing says as well, because
	// the client half imports nothing of the host half.
	ErrNoKRLListing = errors.New(hostanswer.NoKRLListing)
	// ErrKRLCheck is a check of [ErrNoKRLListing] that did not run to its end: ssh or a step on the host failed, or a deadline
	// or cap ended it. It is neither that refusal nor a pass.
	ErrKRLCheck = errors.New("enrol: the check that the host's OpenSSH can list a key revocation list could not run")
)

type ProbeConfig struct {
	// Environ is the process environment, of which ssh gets only what [ownerssh.Env] keeps.
	Environ []string
	// Config is an ssh config file passed as -F, or "" for the owner's own. OpenSSH reads ~ from the password database and
	// not from $HOME, so a test names one.
	Config  string
	Scratch string
	// Port is the port that ssh connects to, or 0 for the one that the owner's config gives.
	Port int
}

func (p ProbeConfig) checkPort() error {
	if p.Port < 0 || p.Port > maxPort {
		return fmt.Errorf("%w: %d", ErrPort, p.Port)
	}
	return nil
}

// makeScratch makes a private directory in base, or in os.TempDir when base is "". A directory whose name ssh would split or
// expand in a file name is removed again and refused with [ErrScratch].
func makeScratch(base, pattern string) (string, error) {
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		return "", fmt.Errorf("enrol: %w", err)
	}
	if strings.ContainsAny(dir, " \t\n\"'\\%$~") {
		return "", errors.Join(fmt.Errorf("%w: %s", ErrScratch, canon.Quote([]byte(dir))), os.RemoveAll(dir))
	}
	return dir, nil
}

// Probe runs the owner's ssh against target and returns what [hosts.Hosts.Decide] takes: the host's ed25519 key and whether
// the owner's known_hosts authenticated it, had no entry, or disagreed. A host that only presents a key gets at most an absent
// result, and a host that cannot list a KRL is [ErrNoKRLListing], or [ErrKRLCheck] when the check did not run.
func Probe(ctx context.Context, p ProbeConfig, target, fingerprint string) (hosts.Seen, error) {
	return probeWith(p, target, fingerprint, func(s prober) (hosts.Seen, error) {
		seen, err := s.readKey(ctx, fingerprint)
		if err != nil {
			return hosts.Seen{}, err
		}
		if err := s.checkKRLListing(ctx, seen.Key); err != nil {
			return hosts.Seen{}, err
		}
		return seen, nil
	})
}

// ProbePresented reads only the key that a host presents, with no credential offered, for a host that has applied its grants and so takes no
// owner login, and returns it with fingerprint carried. It proves nothing about whether the host holds the key: only the owner's
// fingerprint, which [hosts.Hosts.Decide] checks, vouches for it.
func ProbePresented(ctx context.Context, p ProbeConfig, target, fingerprint string) (hosts.Seen, error) {
	return probeWith(p, target, fingerprint, func(s prober) (hosts.Seen, error) {
		key, err := s.learnKey(ctx)
		if err != nil {
			return hosts.Seen{}, err
		}
		return hosts.Seen{Key: key, Fingerprint: fingerprint}, nil
	})
}

// probeWith checks the arguments before any ssh runs and removes the steps' private directory on the way out, with a
// result and with a refusal. steps returns [hosts.Seen] only with a nil error.
func probeWith(p ProbeConfig, target, fingerprint string, steps func(prober) (hosts.Seen, error)) (seen hosts.Seen, err error) {
	if err := hosts.CheckFingerprint(fingerprint); err != nil {
		return hosts.Seen{}, err
	}
	if err := checkTarget(target); err != nil {
		return hosts.Seen{}, err
	}
	if err := p.checkPort(); err != nil {
		return hosts.Seen{}, err
	}
	dir, err := makeScratch(p.Scratch, "tilism-probe-")
	if err != nil {
		return hosts.Seen{}, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			seen, err = hosts.Seen{}, errors.Join(err, fmt.Errorf("enrol: %w", rmErr))
		}
	}()
	return steps(prober{cfg: p, target: target, dir: dir})
}

// checkTarget refuses with [ErrBadTarget] a target that is not a reach of a policy host ([policydoc.ValidReach]), so that
// every ssh reaches the destination that the policy names and none reads it as an option.
func checkTarget(target string) error {
	if !policydoc.ValidReach(target) {
		return fmt.Errorf("%w: %s", ErrBadTarget, canon.Quote([]byte(target)))
	}
	return nil
}

func (s prober) readKey(ctx context.Context, fingerprint string) (hosts.Seen, error) {
	out, err := s.ssh(ctx, limits(maxKeyOutput), []string{"-o", "StrictHostKeyChecking=yes"}, hostKeyCommand)
	if overLimit(err) {
		return hosts.Seen{}, err
	}
	var owned ssh.PublicKey
	if err == nil {
		if owned, err = hostKey(out); err != nil {
			return hosts.Seen{}, err
		}
		if fingerprint == "" {
			return hosts.Seen{Key: owned, KnownHosts: hosts.KnownHostsAuthenticated}, nil
		}
	}
	presented, err := s.presentedKey(ctx)
	if err != nil {
		return hosts.Seen{}, err
	}
	known := hosts.KnownHostsAuthenticated
	switch {
	case owned == nil:
		if known, err = s.knownHostsState(ctx); err != nil {
			return hosts.Seen{}, err
		}
	case !bytes.Equal(owned.Marshal(), presented.Marshal()):
		return hosts.Seen{}, mismatch(owned, presented)
	}
	return hosts.Seen{Key: presented, KnownHosts: known, Fingerprint: fingerprint}, nil
}

func limits(maxStdout int) ownerssh.Limits {
	return ownerssh.Limits{Deadline: deadline, MaxStdout: maxStdout, MaxStderr: maxStderr}
}

func overLimit(err error) bool {
	return errors.Is(err, ownerssh.ErrDeadline) || errors.Is(err, ownerssh.ErrTooLong)
}

type prober struct {
	cfg    ProbeConfig
	target string
	dir    string
}

func (s prober) ssh(ctx context.Context, l ownerssh.Limits, options []string, remote string) ([]byte, error) {
	return ownerssh.Run(ctx, sshArgv(ctx, s.cfg, options, s.target, remote), nil, s.cfg.Environ, l)
}

// sshArgv is the 1 ssh command line of this package, which starts with [ownerssh.Options] so that only known_hosts files
// vouch for a key. A port of cfg is an option of the command line, which the owner's config cannot override.
func sshArgv(ctx context.Context, cfg ProbeConfig, options []string, target, remote string) []string {
	argv := []string{"ssh"}
	if cfg.Config != "" {
		argv = append(argv, "-F", cfg.Config)
	}
	argv = append(argv, ownerssh.Options(ctx, cfg.Environ)...)
	if cfg.Port != 0 {
		argv = append(argv, "-o", "Port="+strconv.Itoa(cfg.Port))
	}
	argv = append(argv, options...)
	argv = append(argv, "--", target)
	if remote != "" {
		argv = append(argv, remote)
	}
	return argv
}

func hostKey(out []byte) (ssh.PublicKey, error) {
	key, err := names.KeyLine(strings.TrimSuffix(string(out), "\n"))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", hosts.ErrNotEd25519, err)
	}
	if !names.HostKey.Allows(key) {
		return nil, fmt.Errorf("%w: the host printed a %s key", hosts.ErrNotEd25519, canon.Quote([]byte(key.Type())))
	}
	return key, nil
}

// pinnedOptions are the options of a session whose only source of host keys is file. KnownHostsCommand=none is there because ssh
// takes a match from any source, so a command in the owner's config could vouch for a host that is not the pin.
func pinnedOptions(file, strict string) []string {
	return []string{"-o", "StrictHostKeyChecking=" + strict, "-o", "HostKeyAlgorithms=" + strings.Join(names.HostKey.Types(), ","),
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + file, "-o", "KnownHostsCommand=none",
		"-o", "CheckHostIP=no", "-o", "HashKnownHosts=no"}
}

func (s prober) presentedKey(ctx context.Context) (ssh.PublicKey, error) {
	key, err := s.learnKey(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.confirmPrinted(ctx, key); err != nil {
		return nil, err
	}
	return key, nil
}

func (s prober) learnKey(ctx context.Context) (ssh.PublicKey, error) {
	learned := filepath.Join(s.dir, "learned")
	_, sshErr := s.ssh(ctx, limits(maxKeyOutput), append(pinnedOptions(learned, "accept-new"), "-o", "PreferredAuthentications=none"), "")
	if overLimit(sshErr) {
		return nil, sshErr
	}
	raw, err := localstate.ReadFile(learned, maxLearnedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("enrol: the host presented no key: %w", errors.Join(hosts.ErrNotEd25519, sshErr))
	}
	if err != nil {
		return nil, fmt.Errorf("enrol: %w", err)
	}
	return savedKey(raw)
}

func (s prober) confirmPrinted(ctx context.Context, key ssh.PublicKey) error {
	pinned, err := OpenSession(s.cfg, s.target, key)
	if err != nil {
		return err
	}
	out, err := pinned.Run(ctx, hostKeyCommand, nil, limits(maxKeyOutput))
	if closeErr := pinned.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if overLimit(err) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoLogin, err)
	}
	printed, err := hostKey(out)
	if err != nil {
		return err
	}
	if !bytes.Equal(printed.Marshal(), key.Marshal()) {
		return mismatch(key, printed)
	}
	return nil
}

// checkKRLListing asks the host pinned to key, the key that the probe returns. Only [krlRefusedStatus] is the refusal.
// Anything else that ends the command, ssh's own failure (exit 255), a step of the script, a deadline or a cap, is
// [ErrKRLCheck], and never a pass.
func (s prober) checkKRLListing(ctx context.Context, key ssh.PublicKey) error {
	pinned, err := OpenSession(s.cfg, s.target, key)
	if err != nil {
		return err
	}
	_, err = pinned.Run(ctx, krlListingCommand, nil, limits(maxKeyOutput))
	if closeErr := pinned.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &exit) && exit.ExitCode() == krlRefusedStatus:
		return ErrNoKRLListing
	}
	return fmt.Errorf("%w: %w", ErrKRLCheck, err)
}

func mismatch(a, b ssh.PublicKey) error {
	return fmt.Errorf("%w: %s and %s", ErrKeyMismatch, ssh.FingerprintSHA256(a), ssh.FingerprintSHA256(b))
}

func savedKey(raw []byte) (ssh.PublicKey, error) {
	var key ssh.PublicKey
	for {
		_, _, k, _, rest, err := ssh.ParseKnownHosts(raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", hosts.ErrNotEd25519, err)
		}
		switch {
		case !names.HostKey.Allows(k):
			return nil, fmt.Errorf("%w: ssh saved a %s key", hosts.ErrNotEd25519, canon.Quote([]byte(k.Type())))
		case key != nil && !bytes.Equal(k.Marshal(), key.Marshal()):
			return nil, fmt.Errorf("%w: ssh saved 2 different keys", hosts.ErrNotEd25519)
		}
		key, raw = k, rest
	}
	if key == nil {
		return nil, fmt.Errorf("%w: ssh saved no key", hosts.ErrNotEd25519)
	}
	return key, nil
}

// knownHostsState says whether the owner's known_hosts files hold any entry for the host that ssh looks up. ssh's own text
// is not read for it.
func (s prober) knownHostsState(ctx context.Context) (hosts.KnownHosts, error) {
	dump, err := s.ssh(ctx, limits(maxConfigDump), []string{"-G"}, "")
	if err != nil {
		return 0, fmt.Errorf("enrol: reading the ssh config of the host: %w", err)
	}
	lookup, files, err := parseConfigDump(string(dump))
	if err != nil {
		return 0, err
	}
	for _, file := range files {
		if _, err := os.Lstat(file); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return 0, fmt.Errorf("enrol: %w", err)
		}
		found, err := s.hasEntry(ctx, lookup, file)
		if err != nil {
			return 0, err
		}
		if found {
			return hosts.KnownHostsDisagrees, nil
		}
	}
	return hosts.KnownHostsAbsent, nil
}

// parseConfigDump reads from `ssh -G` the name that known_hosts holds the host under and every known_hosts file, refusing
// a file name that is not absolute. ssh prints a name with a space as 2 words, so a cut name is refused when its second
// part is relative.
func parseConfigDump(dump string) (lookup string, files []string, err error) {
	var hostname, alias, portText string
	var userFiles, globalFiles []string
	for line := range strings.Lines(dump) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch key {
		case "hostname":
			hostname = value
		case "port":
			portText = value
		case "hostkeyalias":
			alias = value
		case "userknownhostsfile":
			userFiles = strings.Fields(value)
		case "globalknownhostsfile":
			globalFiles = strings.Fields(value)
		}
	}
	port, portErr := strconv.Atoi(portText)
	if hostname == "" || portErr != nil || port < 1 || port > maxPort {
		return "", nil, errors.New("enrol: ssh did not say which host name and port it looks up in known_hosts")
	}
	// OpenSSH looks a HostKeyAlias up as it is and adds no port to it, and a host name with the port when it is not 22.
	lookup = alias
	if alias == "" {
		lookup = hostname
		if port != defaultSSHPort {
			lookup = "[" + hostname + "]:" + portText
		}
	}
	for _, file := range append(userFiles, globalFiles...) {
		switch {
		case file == "none":
		case filepath.IsAbs(file):
			files = append(files, file)
		default:
			return "", nil, fmt.Errorf("enrol: a known_hosts file of ssh that is not an absolute path: %s", canon.Quote([]byte(file)))
		}
	}
	return lookup, files, nil
}

// hasEntry reports whether file holds an entry for lookup, of any key type, hashed or not. Any ssh-keygen -F exit other
// than 0 or 1 is a refusal, because a file that cannot be read must not be read as 1 with no entry.
func (s prober) hasEntry(ctx context.Context, lookup, file string) (bool, error) {
	_, err := ownerssh.Run(ctx, []string{"ssh-keygen", "-F", lookup, "-f", file}, nil, s.cfg.Environ, limits(maxKeyOutput))
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, ownerssh.ErrTooLong):
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return false, nil
	}
	return false, fmt.Errorf("%w: %s: %w", ErrSearch, canon.Quote([]byte(file)), err)
}
