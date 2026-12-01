package enrol

import (
	"errors"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrNoOwnerBlock is a server that the owner's ssh config has no block for, so that no session as the owner reaches it. The
// owner's own login is never the fallback, because an applied server takes only tilism's live keys.
var ErrNoOwnerBlock = errors.New("enrol: the owner's ssh config has no block for that server")

// OwnerConfig is the owner's ssh config as [WriteOwnerConfig] wrote it, and the 1 owner of how this device runs ssh to an
// applied server, trusting only the key its known_hosts holds. Sessions log in as the user of the server's target in the
// verified head, not the config's User.
type OwnerConfig struct {
	path    string
	dir     string
	refused map[string]string
	// users holds the user of each server's target, by name, from the head's host entries and nothing else, so that no
	// flag or file can point a session at another account.
	users map[string]string
}

// WriteOwnerConfig writes the owner's ssh config and known_hosts for in.Head and in.Hosts and returns what it wrote, running
// no ssh and keeping none of [sshconfig.Written]'s notes. The caller holds the owner lock unless in.Out names a directory of
// its own.
func WriteOwnerConfig(in sshconfig.Input) (OwnerConfig, error) {
	written, err := sshconfig.Write(in)
	if err != nil {
		return OwnerConfig{}, err
	}
	c := OwnerConfig{path: in.ConfigFile(), refused: map[string]string{}, users: map[string]string{}}
	for e := range in.Head.Hosts.All() {
		c.refused[e.Name] = ""
		if user, ok := policydoc.TargetUser(e.Value.Target); ok {
			c.users[e.Name] = user
		}
	}
	for _, s := range written.Skipped {
		if _, listed := c.refused[s.Name]; listed {
			c.refused[s.Name] = s.Reason
		}
	}
	return c, nil
}

// WritePrivateOwnerConfig is [WriteOwnerConfig] into a new 0700 directory in os.TempDir, so that it writes no shared file and
// needs no owner lock. It is for `ca uninstall`, which a busy lock must never stop and whose write of the shared known_hosts
// could bring back an admin key that a newer head dropped.
func WritePrivateOwnerConfig(in sshconfig.Input) (OwnerConfig, error) {
	dir, err := makeScratch("", "tilism-owner-")
	if err != nil {
		return OwnerConfig{}, err
	}
	in.Out = dir
	c, err := WriteOwnerConfig(in)
	if err != nil {
		return OwnerConfig{}, errors.Join(err, os.RemoveAll(dir))
	}
	c.dir = dir
	return c, nil
}

// Close removes the private directory of a config from [WritePrivateOwnerConfig], after the last session that it opened has
// ended, and does nothing for the owner's shared config.
func (c OwnerConfig) Close() error {
	if c.dir == "" {
		return nil
	}
	if err := os.RemoveAll(c.dir); err != nil {
		return fmt.Errorf("enrol: %w", err)
	}
	return nil
}

// Refusal is why the config has no block for server, which is "" when it has one. A server that the head does not list has
// none either, whatever the config says of a pattern that spells its name.
func (c OwnerConfig) Refusal(server string) string {
	reason, listed := c.refused[server]
	if !listed {
		return "the policy that this device last stored lists no server " + canon.Quote([]byte(server))
	}
	return reason
}

// Check makes the refusal of [OwnerConfig.Open] without running ssh: a server that is no server name
// ([names.ValidLowerHost]), and one that has no block ([ErrNoOwnerBlock]).
func (c OwnerConfig) Check(server string) error {
	if !names.ValidLowerHost(server) {
		return fmt.Errorf("enrol: %s is not a server name in lower case", canon.Quote([]byte(server)))
	}
	if reason := c.Refusal(server); reason != "" {
		return fmt.Errorf("%w: %s, %s", ErrNoOwnerBlock, server, reason)
	}
	return nil
}

// Open is the [Session] that runs ssh to server as the user of its target, after [OwnerConfig.Check] and before any ssh
// runs. The destination is user@server, because ssh takes the user of the command line over the block's User, which may
// be another of the owner's accounts or none.
func (c OwnerConfig) Open(environ []string, server string) (*Session, error) {
	if err := c.Check(server); err != nil {
		return nil, err
	}
	user, ok := c.users[server]
	if !ok {
		return nil, fmt.Errorf("%w: %s, its target's user is unknown", ErrNoOwnerBlock, server)
	}
	return &Session{cfg: ProbeConfig{Environ: environ, Config: c.path}, target: user + "@" + server}, nil
}
