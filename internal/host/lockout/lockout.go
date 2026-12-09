// Package lockout holds the checks that refuse a generation which would leave an account it gives a way in unable to log
// in, by asking sshd (`sshd -T -C`) and the host's name service. They refuse only a generation that widens access, since
// a refusal must never keep a revocation, a revert or Heal from landing.
package lockout

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var (
	// ErrRefused is an account that sshd would not let in by key at all: by its access directives, a login shell that is
	// not an executable file, or algorithm lists or PubkeyAuthOptions that turn the owner's keys away, or the root or
	// emergency keys' account that the host does not have.
	ErrRefused = errors.New("lockout: sshd refuses an account that the generation gives a way in")
	// ErrTrapped is an account that sshd lets in whose logins end at once, reach no shell or need more than its key.
	ErrTrapped = errors.New("lockout: the logins of an account that the generation gives a way in cannot reach it")
	// ErrOverridden is a setting of tilism's drop-in that another line of sshd's configuration wins over, so that sshd
	// does not read the generation's key files, its KRL or its host certificate for the account, or a HostKeyAlgorithms
	// that keeps sshd from offering the host certificate that it reads.
	ErrOverridden = errors.New("lockout: another line of sshd's configuration wins over Tilism Access's drop-in")
	// ErrUnjudged is an account that could not be judged, because `sshd -T` or the name service failed, its entry was bad,
	// or the check ran past its deadline. A generation that widens access is refused when it cannot be judged.
	ErrUnjudged = errors.New("lockout: whether sshd lets an account in cannot be told")
	// ErrNoAccount is an account that the host does not have, by a name service whose sources are all local, which
	// [Checker.KeyLoginRefusal] was not told that apply makes.
	ErrNoAccount = errors.New("lockout: the host has no such account")

	// errPrintedTwice is a passwd entry that getent printed for an account more than once. The check does not guess which
	// is the account's, since a directory writer can print a line for another account through a gecos field with a line
	// break.
	errPrintedTwice = errors.New("getent printed 2 entries for it")
)

const (
	// checkTimeout bounds a whole check, every account's lookups and `sshd -T` together, since it runs under the state
	// lock and a revocation record waits behind it.
	checkTimeout = 60 * time.Second
	// loopback is the connection part of every `sshd -T -C` spec that the checks ask. [Checker.KeyLoginRefusal] judges the
	// lines that hold for some connections only by reading them, so loopback's own blocks can't make it let a login in.
	loopback = "host=localhost,addr=127.0.0.1"
)

// owned are the settings of the drop-in that name a file of the generation, which sshd must take from the drop-in for
// every account. sshd keeps the first value of the first 2, and every HostCertificate line adds a certificate.
var owned = []string{"AuthorizedKeysFile", "RevokedKeys", "HostCertificate"}

type Runner interface {
	Output(runner.Cmd) ([]byte, error)
}

// Login is an account that a generation gives a way in. Owner is that it is a way in of the owner's, which a failure
// refuses, and Required that it is the root or emergency keys' account, which a generation that widens must find on the
// host.
type Login struct {
	Account  string
	Owner    bool
	Required bool
	KeyTypes []string
	CATypes  []string
}

// Logins are the accounts whose keys file out holds a line, by name, where g is the document that out renders. The root
// account is g's RootAccount, and root itself on a host that logs root in directly.
func Logins(g bundle.Grants, out render.Output) []Login {
	root := cmp.Or(g.RootAccount, names.RootAccount)
	var breakGlass string
	if g.BreakGlass.Len() > 0 {
		breakGlass = render.BreakGlassAccount(g)
	}
	var logins []Login
	for _, p := range slices.Sorted(maps.Keys(out.Files)) {
		name, ok := strings.CutPrefix(p, render.KeysDir+"/")
		if !ok || len(out.Files[p].Data) == 0 {
			continue
		}
		a, _ := g.Accounts.Get(name)
		required := name == root || name == breakGlass
		l := Login{Account: name, Owner: required || a.AdminPrincipals.Len() > 0, Required: required}
		if a.AdminPrincipals.Len() > 0 {
			l.KeyTypes, l.CATypes = loginCertTypes(), keyTypes(g.AdminKeys)
		}
		if name == breakGlass {
			l.KeyTypes = append(l.KeyTypes, keyTypes(g.BreakGlass)...)
		}
		logins = append(logins, l)
	}
	return logins
}

// Checker asks the host. Config is the host's sshd configuration with its DropIn, and FS is the host's files rooted at
// "/", which the name service, the login shell and the program of a ForceCommand are read from.
type Checker struct {
	Run     Runner
	Config  sshdconf.Reader
	timeout time.Duration
}

// Check judges each login under candidate, a config file that `sshd -t` accepted, with dropIn as the staged drop-in. The
// error is the first failure of an owner's way in, which wraps 1 of the errors above, and any other failure is a danger
// line; a Required login on an account that the host lacks is refused, since the owner's keys would reach nothing. The
// whole check runs under 1 deadline, past which it is ErrUnjudged.
func (c Checker) Check(ctx context.Context, candidate string, dropIn []byte, logins []Login) (dangers []string, err error) {
	want, err := ownSettings(dropIn)
	if err != nil {
		return nil, fmt.Errorf("%w: the staged drop-in: %w", ErrUnjudged, err)
	}
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	accounts, gap, err := c.lookup(ctx, logins)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnjudged, err)
	}
	for _, l := range logins {
		var err error
		switch a, found := accounts[l.Account]; {
		case found:
			err = c.judge(ctx, candidate, want, a, l)
		case l.Owner && !l.Required:
			dangers = append(dangers, missing([]string{l.Account}, gap)...)
			continue
		case gap != nil:
			err = fmt.Errorf("%w: %s: %w", ErrUnjudged, l.Account, gap)
		case l.Required:
			// A host that is rolled back never applies a refused document again, so making the account is not enough
			// there, and the owner publishes again.
			err = fmt.Errorf("%w: %s; create the account on the host and publish again, or publish a document that names one that the host has", ErrRefused, absent(l.Account))
		default:
			continue
		}
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return nil, fmt.Errorf("%w: the check ran past its deadline: %w", ErrUnjudged, err)
		case l.Owner:
			return nil, err
		default:
			dangers = append(dangers, fmt.Sprintf("%v, which refuses only an account that the owner logs in through", err))
		}
	}
	return dangers, nil
}

// Revocations are the danger lines of a generation that does not widen access, such as sshd applying another RevokedKeys
// than the drop-in's for an account. It never refuses, so that a revocation lands. The lookup comes last, so that a name
// service that hangs cannot use up the deadline that `sshd -T` needs.
func (c Checker) Revocations(ctx context.Context, candidate string, dropIn []byte, logins []Login) []string {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	var dangers []string
	if want, err := ownSettings(dropIn); err == nil && want["revokedkeys"] != nil {
		dangers = c.revoked(ctx, candidate, want["revokedkeys"], logins)
	}
	return append(dangers, c.absentOwners(ctx, logins)...)
}

// revoked are Revocations' lines for the accounts of logins for which sshd applies another RevokedKeys than want, or
// which `sshd -T` could not be asked about.
func (c Checker) revoked(ctx context.Context, candidate string, want []string, logins []Login) []string {
	var dangers, off, unasked []string
	for _, l := range logins {
		switch t, err := c.ask(ctx, candidate, l.Account); {
		case err != nil:
			unasked = append(unasked, l.Account)
		case !slices.Equal(t["revokedkeys"], want):
			off = append(off, l.Account)
		}
	}
	if len(off) > 0 {
		dangers = append(dangers, fmt.Sprintf("revocations are not in force for %s: sshd applies another RevokedKeys%s", strings.Join(off, ", "), c.winner("revokedkeys")))
	}
	if len(unasked) > 0 {
		dangers = append(dangers, fmt.Sprintf("whether revocations are in force for %s cannot be told: sshd -T could not be asked", strings.Join(unasked, ", ")))
	}
	return dangers
}

// absentOwners are the danger lines for the owner's ways in of logins that the name service has no entry for. An
// account whose entry was read is never reported.
func (c Checker) absentOwners(ctx context.Context, logins []Login) []string {
	owners := slices.DeleteFunc(slices.Clone(logins), func(l Login) bool { return !l.Owner })
	if len(owners) == 0 {
		return nil
	}
	accounts, gap, err := c.lookup(ctx, owners)
	var unfound []string
	for _, l := range owners {
		if _, found := accounts[l.Account]; !found {
			unfound = append(unfound, l.Account)
		}
	}
	return missing(unfound, cmp.Or(err, gap))
}

// missing are the danger lines for the owner's ways in on accounts that the name service has no entry for: 1 for each
// that the host lacks when cause is nil, and else 1 for them all, since cause leaves the host unable to tell.
func missing(accounts []string, cause error) []string {
	if len(accounts) == 0 {
		return nil
	}
	if cause != nil {
		return []string{fmt.Sprintf("the host cannot tell whether it has %s, so the owner's keys may reach nothing there: %v", strings.Join(accounts, ", "), cause)}
	}
	lines := make([]string, len(accounts))
	for i, a := range accounts {
		lines[i] = absent(a) + "; create the account on the host, or change the document to name one that the host has"
	}
	return lines
}

// absent says that the host has no account for an owner's way in. Account names are validated by the document, so the
// name is plain text.
func absent(account string) string {
	return account + ": the host has no such account, so the owner's keys for it reach nothing"
}

func (c Checker) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, cmp.Or(c.timeout, checkTimeout))
}

func (c Checker) nss() nss.Reader { return nss.Reader{Runner: c.Run, Host: c.Config.FS} }

type account struct {
	name   string
	root   bool
	shell  string
	groups []string
	unread error
	// unmade is an account that the host does not have yet, which apply makes, so its groups and shell are not judged
	unmade bool
}

// lookup is each account of logins that getent printed an entry for, by name. An entry that does not parse, or a name
// printed twice, has unread set, which fails that account alone, and gap means an account with no entry may still be
// there.
func (c Checker) lookup(ctx context.Context, logins []Login) (accounts map[string]account, gap, err error) {
	keys := make([]string, len(logins))
	for i, l := range logins {
		keys[i] = l.Account
	}
	entries, err := c.nss().Lookup(ctx, "passwd", keys)
	if errors.Is(err, nss.ErrRead) || errors.Is(err, nss.ErrUnprinted) {
		gap, err = err, nil
	}
	if err != nil {
		return nil, nil, err
	}
	accounts = map[string]account{}
	for _, e := range entries {
		name, _, _ := strings.Cut(e, ":")
		if !slices.Contains(keys, name) {
			continue
		}
		if _, seen := accounts[name]; seen {
			accounts[name] = account{name: name, unread: errPrintedTwice}
			continue
		}
		uid, _, err := nss.ParsePasswd(e, name)
		if err != nil {
			accounts[name] = account{name: name, unread: err}
			continue
		}
		accounts[name] = account{name: name, root: uid == 0, shell: e[strings.LastIndexByte(e, ':')+1:]}
	}
	return accounts, gap, nil
}

func (c Checker) judge(ctx context.Context, candidate string, want map[string][]string, a account, l Login) error {
	t, a, err := c.settings(ctx, candidate, a)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrUnjudged, a.name, err)
	}
	if f := cmp.Or(c.refusal(t, a, someClients), finding{why: keyRefusal(t, l)}); f.why != "" {
		return fmt.Errorf("%w: %s: %s", ErrRefused, a.name, f.why)
	}
	if f := c.trap(t, a, l.Owner); f.why != "" {
		return fmt.Errorf("%w: %s: %s", ErrTrapped, a.name, f.why)
	}
	return c.overridden(t, want, a.name)
}

// KeyLoginRefusal is each reason that sshd, under config, could turn away a key login of the account name as a way in of
// the owner's from any address, and none when it lets every such login in. An account that the host lacks is
// [ErrNoAccount] unless applyMakes is set, when the rows on its shell and groups are not judged. The other errors wrap
// [ErrUnjudged].
func (c Checker) KeyLoginRefusal(ctx context.Context, config, name string, applyMakes bool) ([]string, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	accounts, gap, err := c.lookup(ctx, []Login{{Account: name}})
	a, found := accounts[name]
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrUnjudged, err)
	case !found && gap != nil:
		return nil, fmt.Errorf("%w: %s: %w", ErrUnjudged, name, gap)
	case !found && !applyMakes:
		return nil, fmt.Errorf("%w: %s", ErrNoAccount, name)
	case !found:
		a = account{name: name, unmade: true}
	}
	t, a, err := c.settings(ctx, config, a)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrUnjudged, name, err)
	}
	var reasons []string
	for _, f := range append(c.refusals(t, a, everyClient), c.traps(t, a, true)...) {
		reasons = append(reasons, c.named(f))
	}
	reasons = append(reasons, c.conditional(a)...)
	if value(t, "usepam") == "yes" {
		reasons = append(reasons, c.pamRefusals(ctx, a)...)
	}
	return reasons, nil
}

func (c Checker) named(f finding) string {
	if at, ok := c.line(f.keyword); ok {
		return f.why + " (" + at + ")"
	}
	return f.why
}

func (c Checker) settings(ctx context.Context, config string, a account) (map[string][]string, account, error) {
	if a.unread != nil {
		return nil, a, a.unread
	}
	t, err := c.ask(ctx, config, a.name)
	if err == nil && !a.unmade && len(t["allowgroups"])+len(t["denygroups"]) > 0 {
		a.groups, err = c.groups(ctx, a.name)
	}
	return t, a, err
}

// ask is what `sshd -T` prints for a login of account from loopback under config. Output that lacks the
// AuthorizedKeysFile line that sshd always prints is not sshd's, and is an error.
func (c Checker) ask(ctx context.Context, config, account string) (map[string][]string, error) {
	out, err := c.Run.Output(runner.Cmd{Ctx: ctx, Name: "sshd", Args: []string{"-T", "-f", config, "-C", "user=" + account + "," + loopback}})
	if err != nil {
		return nil, fmt.Errorf("sshd -T: %w", err)
	}
	t := sshdconf.Settings(out)
	if t["authorizedkeysfile"] == nil {
		return nil, errors.New("sshd -T printed no AuthorizedKeysFile line")
	}
	return t, nil
}

// groups are the names of the groups that account is in, as OpenSSH's ga_init reads them: its gids, each named by the
// group database, and a gid that the database lacks names none. A name with a space in it stays 1 name.
func (c Checker) groups(ctx context.Context, account string) ([]string, error) {
	gids, err := c.nss().GroupIDs(ctx, account)
	if err != nil {
		return nil, err
	}
	entries, err := c.nss().Lookup(ctx, "group", gids)
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(entries))
	for _, e := range entries {
		if _, err := nss.GroupGID(e); err != nil {
			return nil, err
		}
		name, _, _ := strings.Cut(e, ":")
		groups = append(groups, name)
	}
	return groups, nil
}

// overridden is ErrOverridden for the first owned setting that sshd does not apply to account as the drop-in sets it, or
// nil. A HostKeyAlgorithms that leaves out a drop-in certificate's algorithm counts, since sshd then answers with the
// plain host key, which an agent refuses.
func (c Checker) overridden(t, want map[string][]string, account string) error {
	for _, name := range owned {
		k := strings.ToLower(name)
		w, ok := want[k]
		switch got := t[k]; {
		case !ok, slices.Equal(got, w), k == "hostcertificate" && !slices.ContainsFunc(w, func(cert string) bool { return !slices.Contains(got, cert) }):
			continue
		}
		return fmt.Errorf("%w: sshd applies another %s for %s%s", ErrOverridden, name, account, c.winner(k))
	}
	if algs := t["hostkeyalgorithms"]; want["hostcertificate"] != nil && algs != nil {
		if missing := missingHostCertType(algs); missing != "" {
			return fmt.Errorf("%w: sshd's HostKeyAlgorithms leaves out %s for %s, so it offers the host key and not the host certificate%s",
				ErrOverridden, missing, account, c.winner("hostkeyalgorithms"))
		}
	}
	return nil
}

// winner names the line whose value sshd keeps for keyword. It only words the error, so a config that First cannot read
// leaves the plain words.
func (c Checker) winner(keyword string) string {
	if at, ok := c.line(keyword); ok {
		return ", since " + at + " sets it first"
	}
	return ", which a Match block or a file that is not read before the drop-in sets"
}

// line is the line whose value sshd keeps for keyword, as "FILE line N", and false when there is none or First cannot
// read the config.
func (c Checker) line(keyword string) (string, bool) {
	if keyword == "" {
		return "", false
	}
	site, found, err := c.Config.First(keyword)
	if err != nil || !found {
		return "", false
	}
	return site.String(), true
}

// ownSettings are the values of the owned settings of the drop-in, by lowercase keyword. render writes no Match block,
// so every line of it is global.
func ownSettings(dropIn []byte) (map[string][]string, error) {
	want := map[string][]string{}
	for line := range strings.SplitSeq(string(dropIn), "\n") {
		k, args, err := sshdconf.Directive(line)
		if err != nil {
			return nil, err
		}
		switch {
		case k == "hostcertificate":
			want[k] = append(want[k], strings.Fields(args)...)
		case slices.ContainsFunc(owned, func(name string) bool { return strings.ToLower(name) == k }):
			want[k] = strings.Fields(args)
		}
	}
	return want, nil
}
