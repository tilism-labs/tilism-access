package sshconfig

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// knownHosts is the text of the owner's known_hosts: 1 @revoked line for each revoked host key of head ([revokedHostKeyLines]), then,
// for each host that both head and store hold, 1 @cert-authority line for each admin key and 1 line for the pinned key. The host's
// name is the HostKeyAlias, so a CA line binds an admin key to the certificates of that 1 host.
func knownHosts(head policydoc.Doc, store hosts.Hosts) ([]byte, error) {
	var authorities []string
	for _, key := range head.AdminKeys.All() {
		line, err := keyText(key.Key)
		if err != nil {
			return nil, err
		}
		authorities = append(authorities, line)
	}
	revoked, err := revokedHostKeyLines(head)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(revoked)
	for e := range head.Hosts.All() {
		pinned, ok := store[e.Name]
		if !ok {
			continue
		}
		pin, err := keyText(pinned.Key)
		if err != nil {
			return nil, err
		}
		for _, authority := range authorities {
			b.WriteString("@cert-authority " + e.Name + " " + authority + "\n")
		}
		b.WriteString(e.Name + " " + pin + "\n")
	}
	return []byte(b.String()), nil
}

// revokedHostKeyLines is 1 `@revoked * KEY` line for each of head's revoked host keys. The pattern is `*` because the list is
// for every server, and ssh refuses a revoked key whether the host offers it plain or in a certificate.
func revokedHostKeyLines(head policydoc.Doc) (string, error) {
	var b strings.Builder
	for _, line := range head.RevokedHostKeys.All() {
		key, err := keyText(line)
		if err != nil {
			return "", err
		}
		b.WriteString("@revoked * " + key + "\n")
	}
	return b.String(), nil
}

func keyText(line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", fmt.Errorf("sshconfig: %w", err)
	}
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal()), nil
}
