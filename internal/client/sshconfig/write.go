package sshconfig

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const knownHostsFile = "known_hosts"

const configHeader = "# written by Tilism Access from the published policy; it is rewritten whole\n"

type Input struct {
	// State is the owner state directory, and Exe is the tilism binary that ssh runs as `ensure` before it connects. Both go
	// into the config, so both pass [CheckPath].
	State, Exe string
	// Head is a policy head that the caller has verified, as [publish.Publisher.FollowHead] gives it. The writer trusts it
	// to be one.
	Head policydoc.Doc
	// Hosts is [hosts.Load] of State, read under the owner lock that the caller holds.
	Hosts hosts.Hosts
	// Out is the directory whose ssh subdirectory receives the known_hosts and the config, or "" for State. The login key,
	// the certificate, the holder's socket and `ensure` stay State's, so the config logs in as the owner does and the
	// owner's own ssh subdirectory is not touched.
	Out string
}

func (in Input) base() string {
	if in.Out != "" {
		return in.Out
	}
	return in.State
}

func (in Input) ConfigFile() string { return ConfigPath(in.base()) }

func (in Input) knownHostsFilePath() string {
	return filepath.Join(in.base(), stateDir, knownHostsFile)
}

// Skipped is a host of the policy that got no block in the config, and why, or a root alias that got no block where the
// host's own block was written. Its known_hosts lines are written all the same.
type Skipped struct {
	Name   string
	Reason string
}

type Written struct {
	Skipped []Skipped
	// Notes is 1 sentence for each host whose block has no User line ([loginUser]): the owner's grants give
	// several accounts there and none is the target's, or the only one is the root account.
	Notes []string
}

// Write rewrites the owner's known_hosts and ssh config from a verified head and this device's pins, and returns the hosts that the
// config left out. known_hosts is written first, from the head and store alone, so that no later refusal keeps trust in what the head
// dropped, and a later refusal keeps the old config, which fails closed. The caller holds the owner lock unless Out is set.
func Write(in Input) (Written, error) {
	if err := CheckPath(in.State); err != nil {
		return Written{}, err
	}
	if in.Out != "" {
		if err := CheckPath(in.Out); err != nil {
			return Written{}, err
		}
	}
	known, err := knownHosts(in.Head, in.Hosts)
	if err != nil {
		return Written{}, err
	}
	if err := localstate.WriteFile(in.knownHostsFilePath(), known); err != nil {
		return Written{}, err
	}
	if err := CheckPath(in.Exe); err != nil {
		return Written{}, err
	}
	sock, err := readagent.LoginSocketPath(in.State)
	if err != nil {
		return Written{}, err
	}
	hops, err := LoadHops(in.State)
	if err != nil {
		return Written{}, err
	}
	config, result := render(in, hops, sock)
	if err := localstate.WriteFile(in.ConfigFile(), config); err != nil {
		return Written{}, err
	}
	return result, nil
}

type target struct {
	ph         policydoc.Host
	user, host string
}

// render is the text of the config and the hosts that it leaves out, in the order of the head and then of the hop list's
// unknown keys.
func render(in Input, hops Hops, sock string) ([]byte, Written) {
	var order []string
	targets := map[string]target{}
	blocked := map[string]string{}
	for e := range in.Head.Hosts.All() {
		order = append(order, e.Name)
		targets[e.Name], blocked[e.Name] = plan(e.Name, e.Value, in.Hosts)
	}
	logins, taken := policydoc.OwnerLogins(in.Head), patternsTaken(in.Head)
	accounts := accountsByHost(logins)
	var b strings.Builder
	b.WriteString(configHeader)
	var result Written
	chain := chains{hops: hops, blocked: blocked}
	for _, name := range order {
		why := blocked[name]
		if why == "" {
			if fault := chain.fault(name); fault != "" {
				why = HopsFile + ": " + fault
			}
		}
		if why != "" {
			result.Skipped = append(result.Skipped, Skipped{Name: name, Reason: why})
			continue
		}
		root, rootSkipped := rootBlockOf(name, targets[name].ph, logins, taken)
		if rootSkipped != nil {
			result.Skipped = append(result.Skipped, *rootSkipped)
		}
		user, note := loginUser(name, targets[name], accounts[name], root)
		if note != "" {
			result.Notes = append(result.Notes, note)
		}
		hostBlock{in: in, name: name, at: targets[name], user: user, hops: hops[name], sock: sock, root: root}.write(&b)
	}
	for _, name := range slices.Sorted(maps.Keys(hops)) {
		if _, ok := blocked[name]; !ok {
			result.Skipped = append(result.Skipped, Skipped{Name: name, Reason: HopsFile + " lists hops for it, and it is no host of the policy"})
		}
	}
	return []byte(b.String()), result
}

// plan decides whether the host name can have a block of its own and gives what it needs from its target, with a reason of ""
// when it can. It can't when the store has no pin, the policy gives no target, or the target is not user@host with a name or an
// address in its 1 spelling, which is all that HostName can safely be given.
func plan(name string, ph policydoc.Host, store hosts.Hosts) (target, string) {
	if _, ok := store[name]; !ok {
		return target{}, "not pinned on this device; run tilism host add " + name
	}
	return splitTarget(ph)
}

func splitTarget(ph policydoc.Host) (target, string) {
	if ph.Target == "" {
		return target{}, "no target in the policy"
	}
	if user, host, ok := policydoc.SplitTarget(ph.Target); ok {
		return target{ph: ph, user: user, host: host}, ""
	}
	return target{}, fmt.Sprintf("the target %s is not user@host with a host name or an address", canon.Quote([]byte(ph.Target)))
}

type hostBlock struct {
	in   Input
	name string
	at   target
	user string
	hops []string
	sock string
	root *rootBlock
}

// write writes the host's blocks. No option sits under the Match line that runs `ensure`, so that `ensure` can fail without
// taking an option of the connection with it.
func (h hostBlock) write(b *strings.Builder) {
	_, patterns := hosts.CertNames(h.name, h.at.ph)
	matched := patterns
	if h.root != nil {
		matched = append(slices.Clone(patterns), h.root.alias)
	}
	b.WriteString("\nMatch originalhost " + strings.Join(matched, ",") + ensureExec(h.in.Exe, "--state", h.in.State, nameWord) + "\n")
	h.options(b, patterns, h.user)
	if h.root != nil {
		h.options(b, []string{h.root.alias}, h.root.account)
	}
}

// options writes 1 Host line for patterns and its options for the account user, with no User line when it is "". The block
// never forwards an agent, and no later `Host *` can turn that on, because ssh keeps the first value of an option.
func (h hostBlock) options(b *strings.Builder, patterns []string, user string) {
	b.WriteString("Host " + strings.Join(patterns, " ") + "\n")
	option := func(key, value string) { writeOption(b, key, value) }
	option("HostName", h.at.host)
	if user != "" {
		option("User", user)
	}
	option("HostKeyAlias", h.name)
	if h.in.Hosts[h.name].HostCert != "" {
		option("HostKeyAlgorithms", hostCertAlgorithms())
	}
	if h.at.ph.Port != 0 && h.at.ph.Port != 22 {
		option("Port", strconv.FormatUint(h.at.ph.Port, 10))
	}
	option("IdentityFile", word(filepath.Join(h.in.State, localstate.LoginPubFile)))
	option("CertificateFile", word(filepath.Join(h.in.State, localstate.LoginCertFile)))
	option("IdentityAgent", word(h.sock))
	option("UserKnownHostsFile", word(h.in.knownHostsFilePath()))
	writeHardening(b)
	if len(h.hops) > 0 {
		option("ProxyJump", strings.Join(h.hops, ","))
	}
}

// hostCertAlgorithms puts the certificate types of [names.HostKey] ahead of ssh's own list, so that ssh asks for the
// certificate first.
func hostCertAlgorithms() string { return "^" + strings.Join(names.HostKey.CertTypes(), ",") }

func writeOption(b *strings.Builder, key, value string) {
	b.WriteString("    " + key + " " + value + "\n")
}

// writeHardening writes the options that every block of tilism's ends with: ssh offers only the block's key, never forwards an
// agent, and checks the host strictly against the block's known_hosts alone. It is the 1 owner of those lines, so that no
// block of either config can lack one.
func writeHardening(b *strings.Builder) {
	for _, o := range [...][2]string{
		{"IdentitiesOnly", "yes"},
		{"ForwardAgent", "no"},
		{"GlobalKnownHostsFile", "/dev/null"},
		{"StrictHostKeyChecking", "yes"},
		{"UpdateHostKeys", "no"},
		{"VerifyHostKeyDNS", "no"},
		{"KnownHostsCommand", "none"},
	} {
		writeOption(b, o[0], o[1])
	}
}
