package sshconfig

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// knownHosts is the text of the owner's known_hosts: for each host that both head and store hold, 1 @cert-authority line for
// each admin key of head and 1 line for the pinned key. The host's name is the HostKeyAlias, so a CA line binds an admin key
// to the certificates of that 1 host.
func knownHosts(head policydoc.Doc, store hosts.Hosts) ([]byte, error) {
	var authorities []string
	for _, key := range head.AdminKeys.All() {
		line, err := keyText(key.Key)
		if err != nil {
			return nil, err
		}
		authorities = append(authorities, line)
	}
	var b strings.Builder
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

func keyText(line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", fmt.Errorf("sshconfig: %w", err)
	}
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal()), nil
}
