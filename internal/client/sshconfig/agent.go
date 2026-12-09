package sshconfig

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// maxAgentLogins is the most routine aliases and approved logins that 1 write of the agent's config holds. Without a cap a
// head of up to 4,096 hosts and 128 roles could make the config, and the lookup that `ensure` runs under every ssh, as long
// as hosts times roles.
const maxAgentLogins = 4096

func overCap() string {
	return fmt.Sprintf("over the cap of %d routine aliases and approved logins in 1 config", maxAgentLogins)
}

type Login struct{ Account, Host string }

// Name is how the result of [WriteAgent] names the login: ACCOUNT@HOST, quoted when either half is not in its grammar. A
// caller that looks for a login in that result asks this method, so that the 2 spell the name alike.
func (l Login) Name() string {
	principal := l.Account + "@" + l.Host
	if _, ok := names.SplitPrincipal(principal); ok {
		return principal
	}
	return canon.Quote([]byte(principal))
}

type AgentInput struct {
	// Dir is the agent directory, and Exe is the tilism binary that ssh runs as `ensure`. Both go into the config, so both
	// pass [CheckPath].
	Dir, Exe string
	// Head is a policy head that the caller has verified. The writer trusts it, using it for the admin keys that ssh accepts
	// as host CAs and for the hosts and grants that decide which logins exist.
	Head  policydoc.Doc
	Agent string
	Key   ssh.PublicKey
	// Approved are the approved certificates that the agent keeps. Each is written as a login only while the head still has its
	// host and an approval grant of the agent for its account.
	Approved []Login
}

// Alias is a routine login of the agent: `ssh Name` logs in to Host as Account with the certificate that `ensure` gets from the
// routine CA for Command, valid up to TTL seconds.
type Alias struct {
	Name, Role, Host, Account, Command string
	TTL                                uint64
}

// AgentAliases is the routine logins that head gives agent, in the head's order, and the logins it leaves out with the reason;
// it is the 1 answer to which login a name ROLE.HOST means. A login must be one that [policydoc.LimitFor] answers as routine,
// which keeps out a login that an approval grant of the same account hides.
func AgentAliases(head policydoc.Doc, agent string) ([]Alias, []Skipped) {
	aliases, skipped := agentAliases(head, agent)
	return aliases, skipped.result()
}

// maxSkipped is how many left-out logins a write names with their reasons. Every `ensure` runs the lookup and a head can
// leave out 524,288, so the list stops here and counts the rest.
const maxSkipped = 64

// skipList names up to [maxSkipped] of the logins that a write leaves out and counts the others, except the approved logins that
// the caller listed, which are always named because a login that has no block is an error to the caller.
type skipList struct {
	list     []Skipped
	approved []Skipped
	more     int
}

func (s *skipList) add(name, reason string) {
	if len(s.list) < maxSkipped {
		s.list = append(s.list, Skipped{Name: name, Reason: reason})
		return
	}
	s.more++
}

// addApproved records an approved login that has no block. The cap of [maxSkipped] never takes it.
func (s *skipList) addApproved(name, reason string) {
	s.approved = append(s.approved, Skipped{Name: name, Reason: reason})
}

func (s *skipList) result() []Skipped {
	out := slices.Concat(s.list, s.approved)
	if s.more > 0 {
		out = append(out, Skipped{Name: "more logins", Reason: fmt.Sprintf("%d more are left out for reasons that this list stops naming after %d", s.more, maxSkipped)})
	}
	return out
}

func agentAliases(head policydoc.Doc, agent string) ([]Alias, *skipList) {
	var mine []policydoc.Grant
	for _, g := range head.Grants.All() {
		if g.Who == agent && (g.Kind() == policydoc.RoutineGrant || g.Kind() == policydoc.EnvelopeGrant) {
			mine = append(mine, g)
		}
	}
	taken := patternsTaken(head)
	var aliases []Alias
	skipped := &skipList{}
	for e := range head.Hosts.All() {
		found, skips := hostAliases(head, agent, e.Name, e.Value, mine, taken)
		for _, s := range skips {
			skipped.add(s.Name, s.Reason)
		}
		for _, a := range found {
			if len(aliases) == maxAgentLogins {
				skipped.add(a.Name, overCap())
				return aliases, skipped
			}
			aliases = append(aliases, a)
		}
	}
	return aliases, skipped
}

type rolePick struct {
	command string
	clash   bool
}

func picksOn(mine []policydoc.Grant, host string, ph policydoc.Host) (picks map[string]rolePick, order []string, envelope string) {
	picks = map[string]rolePick{}
	for _, g := range mine {
		if !policydoc.MatchHost(g.On, host, ph) {
			continue
		}
		if g.Kind() == policydoc.EnvelopeGrant {
			if envelope == "" {
				envelope = g.As
			}
			continue
		}
		switch p, ok := picks[g.As]; {
		case !ok:
			picks[g.As] = rolePick{command: g.Command}
			order = append(order, g.As)
		case p.command != g.Command:
			picks[g.As] = rolePick{command: p.command, clash: true}
		}
	}
	return picks, order, envelope
}

func hostAliases(head policydoc.Doc, agent, host string, ph policydoc.Host, mine []policydoc.Grant, taken map[string]string) ([]Alias, []Skipped) {
	picks, order, envelope := picksOn(mine, host, ph)
	var aliases []Alias
	var skipped []Skipped
	if envelope != "" {
		skipped = append(skipped, Skipped{Name: envelope + "." + host, Reason: "root on demand is v0.2"})
	}
	_, noTarget := splitTarget(ph)
	for _, role := range order {
		name := role + "." + host
		p := picks[role]
		r, ok := head.Roles.Get(role)
		if !ok {
			continue
		}
		// A login that the head hides is no alias in any shape, so it is judged before the clash of commands, which would
		// otherwise ask the owner to fix a login that could never be one.
		l, ok := policydoc.LimitFor(head, agent, host, r.Account, p.command)
		if !ok || !l.Role {
			continue
		}
		if p.clash {
			skipped = append(skipped, Skipped{Name: name, Reason: fmt.Sprintf("2 grants give %s on %s with different commands", role, host)})
			continue
		}
		if why := aliasFault(name, host, noTarget, taken); why != "" {
			skipped = append(skipped, Skipped{Name: name, Reason: why})
			continue
		}
		aliases = append(aliases, Alias{
			Name: name, Role: role, Host: host, Account: r.Account, Command: p.command,
			TTL: uint64(l.Max / time.Second), //nolint:gosec // G115: LimitFor gives a positive lifetime of at most a day
		})
	}
	return aliases, skipped
}

func aliasFault(name, host, noTarget string, taken map[string]string) string {
	if noTarget != "" {
		return noTarget
	}
	if other, clash := taken[name]; clash {
		return fmt.Sprintf("the login would be called %s, which is a name of the host %s", name, other)
	}
	if !hosts.ValidSSHHost(name) {
		return fmt.Sprintf("the login of %s would be called %s, which is not a host name that ensure takes", host, name)
	}
	return ""
}

// agentBlock is 1 login of the agent's config. A routine login is an alias that gets its user from an option, and an approved
// login is the host's own names, which only the account that was approved matches.
type agentBlock struct {
	matches  []string
	approved bool
	account  string
	at       target
	cert     string
}

const loginsFile = "logins"

// agentMatchPattern makes the agent config's `Match originalhost` line fire for every name. Its term `!*'*` keeps out a name
// that holds a single quote, the only byte that ends the single-quoted word [quotedNameWord] in the exec command, so that no
// name reaches a shell with more than itself.
const agentMatchPattern = `"*,!*'*"`

func AgentLoginsPath(dir string) string { return filepath.Join(dir, stateDir, loginsFile) }

// WriteAgent writes the agent's ssh files from a verified head and returns the logins that the logins file left out; it takes no
// lock, and the caller holds the agent's. The files are written public key, then known_hosts, then logins, then config, so that a
// logins file that can't be written leaves no block without the trust line that its host needs.
func WriteAgent(in AgentInput) ([]Skipped, error) {
	if err := checkAgentInput(in); err != nil {
		return nil, err
	}
	sock, err := readagent.LoginSocketPath(in.Dir)
	if err != nil {
		return nil, err
	}
	pub, err := keyText(strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(in.Key)), "\n"))
	if err != nil {
		return nil, err
	}
	blocks, skipped, err := agentBlocks(in)
	if err != nil {
		return nil, err
	}
	known, err := agentKnownHosts(in.Head, blocks)
	if err != nil {
		return nil, err
	}
	if err := localstate.WriteFile(filepath.Join(in.Dir, localstate.AgentPubFile), []byte(pub+"\n")); err != nil {
		return nil, err
	}
	if err := localstate.WriteFile(filepath.Join(in.Dir, stateDir, knownHostsFile), known); err != nil {
		return nil, err
	}
	if err := localstate.WriteFile(AgentLoginsPath(in.Dir), renderAgentLogins(in, blocks, sock)); err != nil {
		return nil, err
	}
	if err := localstate.WriteFile(ConfigPath(in.Dir), renderAgentStub(in)); err != nil {
		return nil, err
	}
	return skipped, nil
}

func checkAgentInput(in AgentInput) error {
	switch {
	case !policydoc.ValidAgentName(in.Agent):
		return fmt.Errorf("sshconfig: %s is not an agent's name", canon.Quote([]byte(in.Agent)))
	case in.Key == nil:
		return fmt.Errorf("sshconfig: the agent has no public key")
	}
	if err := CheckPath(in.Dir); err != nil {
		return err
	}
	return CheckPath(in.Exe)
}

func agentBlocks(in AgentInput) ([]hostLogins, []Skipped, error) {
	aliases, skipped := agentAliases(in.Head, in.Agent)
	byHost := map[string][]agentBlock{}
	for _, a := range aliases {
		ph, _ := in.Head.Hosts.Get(a.Host)
		at, _ := splitTarget(ph)
		cert, err := localstate.RoutineCertFile(in.Dir, a.Name)
		if err != nil {
			return nil, nil, err
		}
		byHost[a.Host] = append(byHost[a.Host], agentBlock{matches: []string{a.Name}, account: a.Account, at: at, cert: cert})
	}
	held := len(aliases)
	seen := map[Login]bool{}
	for _, l := range in.Approved {
		if seen[l] {
			skipped.addApproved(l.Name(), "the same login is listed twice")
			continue
		}
		seen[l] = true
		if held == maxAgentLogins {
			skipped.addApproved(l.Name(), overCap())
			continue
		}
		b, why := approvedBlock(in, l)
		if why != "" {
			skipped.addApproved(l.Name(), why)
			continue
		}
		byHost[l.Host] = append(byHost[l.Host], b)
		held++
	}
	var out []hostLogins
	for e := range in.Head.Hosts.All() {
		if blocks := byHost[e.Name]; len(blocks) > 0 {
			out = append(out, hostLogins{name: e.Name, ph: e.Value, blocks: blocks})
		}
	}
	return out, skipped.result(), nil
}

type hostLogins struct {
	name   string
	ph     policydoc.Host
	blocks []agentBlock
}

// approvedBlock is the block of the approved login l, or the reason it has none. The login's names are checked by the function
// that makes the certificate's path, so the value checked is the value used.
func approvedBlock(in AgentInput, l Login) (agentBlock, string) {
	cert, err := localstate.ApprovedCertFile(in.Dir, l.Account, l.Host)
	if err != nil {
		return agentBlock{}, err.Error()
	}
	ph, ok := in.Head.Hosts.Get(l.Host)
	if !ok {
		return agentBlock{}, "the policy has no host " + l.Host
	}
	if limit, held := policydoc.LimitFor(in.Head, in.Agent, l.Host, l.Account, ""); !held || limit.Role {
		return agentBlock{}, "no approval grant of the policy gives " + l.Account + " on " + l.Host
	}
	at, why := splitTarget(ph)
	if why != "" {
		return agentBlock{}, why
	}
	_, patterns := hosts.CertNames(l.Host, ph)
	return agentBlock{matches: patterns, approved: true, account: l.Account, at: at, cert: cert}, ""
}

// agentKnownHosts holds 1 @revoked line for each revoked host key of the head, then 1 @cert-authority line for each admin
// key for each host that has a block, and no other line. The config sets the host's name as the HostKeyAlias, so ssh looks
// the host up under it.
func agentKnownHosts(head policydoc.Doc, withBlocks []hostLogins) ([]byte, error) {
	revoked, err := revokedHostKeyLines(head)
	if err != nil {
		return nil, err
	}
	var authorities []string
	for _, key := range head.AdminKeys.All() {
		line, err := keyText(key.Key)
		if err != nil {
			return nil, err
		}
		authorities = append(authorities, line)
	}
	var b strings.Builder
	b.WriteString(revoked)
	for _, h := range withBlocks {
		_, patterns := hosts.CertNames(h.name, h.ph)
		for _, authority := range authorities {
			b.WriteString("@cert-authority " + strings.Join(patterns, ",") + " " + authority + "\n")
		}
	}
	return []byte(b.String()), nil
}

// renderAgentStub is the agent's config, the same for every head: a Match line with no body that runs `ensure`, a Match line
// true for every name, then an Include of the logins file. ssh opens the Include only when it reaches it, so it reads the logins
// that `ensure` just rewrote, whatever `ensure` exits with. No option sits under the exec line, so a failing `ensure` takes no
// option of the connection.
func renderAgentStub(in AgentInput) []byte {
	var b strings.Builder
	b.WriteString(configHeader)
	b.WriteString("Match originalhost " + agentMatchPattern + ensureExec(in.Exe, "--agent-dir", in.Dir, quotedNameWord) + "\n")
	b.WriteString("Match all\n")
	b.WriteString("Include " + word(AgentLoginsPath(in.Dir)) + "\n")
	return []byte(b.String())
}

// renderAgentLogins is the text of the agent's logins file: a Host line for a routine alias or a Match line for an approved
// login, which only its own account matches. Neither line runs a command, since the stub's does for every name.
func renderAgentLogins(in AgentInput, withBlocks []hostLogins, sock string) []byte {
	var b strings.Builder
	b.WriteString(configHeader)
	for _, h := range withBlocks {
		for _, blk := range h.blocks {
			patterns := strings.Join(blk.matches, ",")
			if blk.approved {
				b.WriteString("\nMatch originalhost " + patterns + " user " + blk.account + "\n")
			} else {
				b.WriteString("\nHost " + patterns + "\n")
			}
			writeAgentOptions(&b, in.Dir, sock, h.name, blk)
		}
	}
	return []byte(b.String())
}

// writeAgentOptions writes the options of 1 login, ending in the hardening that the owner's blocks have. The key is named by
// its public half, which the login holder answers for, and no block has a ProxyJump.
func writeAgentOptions(b *strings.Builder, dir, sock, host string, blk agentBlock) {
	option := func(key, value string) { writeOption(b, key, value) }
	option("HostName", blk.at.host)
	if !blk.approved {
		option("User", blk.account)
	}
	option("HostKeyAlias", host)
	option("HostKeyAlgorithms", hostCertAlgorithms())
	if blk.at.ph.Port != 0 && blk.at.ph.Port != 22 {
		option("Port", strconv.FormatUint(blk.at.ph.Port, 10))
	}
	option("IdentityFile", word(filepath.Join(dir, localstate.AgentPubFile)))
	option("CertificateFile", word(blk.cert))
	option("IdentityAgent", word(sock))
	option("UserKnownHostsFile", word(filepath.Join(dir, stateDir, knownHostsFile)))
	writeHardening(b)
}
