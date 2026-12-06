package policy

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// plainShellGrants are the routine grants of d that open a plain shell ([plainShell]) while the vendor holds d's routine CA,
// and none under a CA that the owner runs or when d names no CA.
func plainShellGrants(d policydoc.Doc) []policydoc.Grant {
	if d.RoutineCA == "" || !d.VendorOperated() {
		return nil
	}
	return openingPlainShell(d)
}

func openingPlainShell(d policydoc.Doc) []policydoc.Grant {
	var out []policydoc.Grant
	for _, g := range d.Grants.All() {
		agent, _ := d.Agents.Get(g.Who)
		if g.Kind() == policydoc.RoutineGrant && plainShell(g, agent) {
			out = append(out, g)
		}
	}
	return out
}

// grantIdentity is the canonical bytes that a grant is signed as, which tell 2 grants apart by every field. A grant with no
// canonical form is named by its print, so that it still compares with itself.
func grantIdentity(g policydoc.Grant) string {
	raw, err := canon.Encode(g)
	if err != nil {
		return fmt.Sprintf("%+v", g)
	}
	return string(raw)
}

// PlainShellWarnings is the line for each routine grant of next that opens a plain shell under a routine CA that Tilism Access holds
// and that the head did not already have under such a CA. A grant with a command, or an agent with a from address, is a bounded line,
// which holds even if the CA is compromised.
func PlainShellWarnings(head, next policydoc.Doc) []string {
	return newPlainShellLines(plainShellGrants(head), plainShellGrants(next))
}

// HostedCAWarnings is [PlainShellWarnings] of head and head's own grants under a routine CA that Tilism Access holds. It
// needs no key for the hosted CA, so `tilism ca managed --json` asks it before the hosted CA is asked to make one.
func HostedCAWarnings(head policydoc.Doc) []string {
	return newPlainShellLines(plainShellGrants(head), openingPlainShell(head))
}

func newPlainShellLines(had, now []policydoc.Grant) []string {
	held := map[string]bool{}
	for _, g := range had {
		held[grantIdentity(g)] = true
	}
	var out []string
	for _, g := range now {
		if !held[grantIdentity(g)] {
			out = append(out, fmt.Sprintf("The grant to %s as %s on %s opens a plain shell, so Tilism Access's hosted CA can sign a certificate that turns on a terminal as that account. A command on the grant, or a from address on the agent, bounds it.", Verbatim(g.Who), Verbatim(g.As), Verbatim(g.On)))
		}
	}
	return out
}
