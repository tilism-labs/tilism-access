package recovery

import (
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type Kind string

const (
	Admin Kind = "admin"
	Read  Kind = "read"
	// BreakGlass is an emergency key that the owner keeps offline, which the policy gives no name.
	BreakGlass Kind = "break-glass"
	Agent      Kind = "agent"
)

// Key is a key that a policy holds, with the name that the policy gives it. A break-glass key has no name.
type Key struct {
	Kind Kind
	Line string
	Name string
}

// id is what 2 keys of 1 kind share when they are 1 key. A policy holds a key once, in 1 role ([policydoc.Doc]), so the kind is
// part of it only to keep an admin key and a read key of 1 secret from being told apart by their names.
func (k Key) id() string { return string(k.Kind) + " " + secretOf(k.Line) }

// secretOf names the secret behind the key line, as [sshsig.SecretID] does, so that a key and its FIDO twin are 1 key.
func secretOf(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return line
	}
	return sshsig.SecretID(k)
}

func keysOf(doc policydoc.Doc) []Key {
	var out []Key
	for _, k := range doc.AdminKeys.All() {
		out = append(out, Key{Kind: Admin, Line: k.Key, Name: k.Label})
	}
	for _, k := range doc.ReadKeys.All() {
		out = append(out, Key{Kind: Read, Line: k.Key, Name: k.Device})
	}
	for _, line := range doc.BreakGlass.All() {
		out = append(out, Key{Kind: BreakGlass, Line: line})
	}
	for a := range doc.Agents.All() {
		out = append(out, Key{Kind: Agent, Line: a.Value.Key, Name: a.Name})
	}
	return out
}

func idSet(keys []Key) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		set[k.id()] = true
	}
	return set
}

func recoveryIDs(doc policydoc.Doc) map[string]bool {
	set := map[string]bool{}
	for _, k := range doc.AdminKeys.All() {
		if k.Kind == policydoc.KindRecovery {
			set[Key{Kind: Admin, Line: k.Key}.id()] = true
		}
	}
	return set
}

func adminLabel(doc policydoc.Doc, line string) string {
	for _, k := range doc.AdminKeys.All() {
		if names.SameKey(k.Key, line) {
			return k.Label
		}
	}
	return fingerprint(line)
}

func fingerprint(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}
