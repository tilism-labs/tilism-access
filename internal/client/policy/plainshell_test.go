package policy

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestPlainShellWarningsNameEachGrantThatTheHostedCAWouldNewlyBeAbleToOpenAShellFor(t *testing.T) {
	t.Parallel()
	const ca = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY6O3agneXvVUDFvK48Phw+bTMoBmoVxadjTLf+FJ20 " + names.HostedCAHost
	plain := policydoc.Grant{Who: "bot", As: "deploy", On: "web1"}
	docOf := func(operator string, from string, grants ...policydoc.Grant) policydoc.Doc {
		return policydoc.Doc{
			RoutineCA: ca, RoutineCAOperator: operator, Grants: policydoc.NewList(grants...),
			Agents: ents(t, policydoc.Entry[policydoc.Agent]{Name: "bot", Value: policydoc.Agent{Key: buildAgentKey, From: from}}),
		}
	}
	tests := []struct {
		name       string
		head, next policydoc.Doc
		want       int
	}{
		{name: "a plain grant under the vendor's CA", head: docOf(names.OperatorCustomer, "", plain), next: docOf("", "", plain), want: 1},
		{name: "a plain grant that the head had under the vendor's CA", head: docOf("", "", plain), next: docOf("", "", plain)},
		{name: "a plain grant that the head had with another ttl", head: docOf("", "", plain), next: docOf("", "", policydoc.Grant{Who: "bot", As: "deploy", On: "web1", TTL: 600}), want: 1},
		{name: "a plain grant under the owner's CA", head: docOf(names.OperatorCustomer, "", plain), next: docOf(names.OperatorCustomer, "", plain)},
		{name: "a grant with a command", head: docOf("", ""), next: docOf("", "", policydoc.Grant{Who: "bot", As: "deploy", On: "web1", Command: "/usr/bin/id"})},
		{name: "an agent with a from address", head: docOf("", ""), next: docOf("", "10.0.0.0/8", plain)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := PlainShellWarnings(tc.head, tc.next)
			if len(got) != tc.want {
				t.Fatalf("PlainShellWarnings = %q, want %d lines", got, tc.want)
			}
			for _, line := range got {
				if !strings.Contains(line, `"bot" as "deploy" on "web1" opens a plain shell`) {
					t.Errorf("the warning does not name the grant:\n%s", line)
				}
			}
		})
	}
}

func TestHostedCAWarningsAreThoseOfTheHeadsOwnGrantsUnderTheVendorsCA(t *testing.T) {
	t.Parallel()
	const ca = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY6O3agneXvVUDFvK48Phw+bTMoBmoVxadjTLf+FJ20 " + names.HostedCAHost
	bot := ents(t, policydoc.Entry[policydoc.Agent]{Name: "bot", Value: policydoc.Agent{Key: buildAgentKey}})
	docOf := func(routineCA, operator string, g policydoc.Grant) policydoc.Doc {
		return policydoc.Doc{RoutineCA: routineCA, RoutineCAOperator: operator, Grants: policydoc.NewList(g), Agents: bot}
	}
	plain := policydoc.Grant{Who: "bot", As: "deploy", On: "web1"}
	tests := []struct {
		name string
		head policydoc.Doc
		want int
	}{
		{"a head with no routine CA", docOf("", "", plain), 1},
		{"a head whose routine CA the owner runs", docOf(ca, names.OperatorCustomer, plain), 1},
		{"a head whose routine CA the vendor holds already", docOf(ca, "", plain), 0},
		{"a grant with a command", docOf(ca, names.OperatorCustomer, policydoc.Grant{Who: "bot", As: "deploy", On: "web1", Command: "/usr/bin/id"}), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := HostedCAWarnings(tc.head); len(got) != tc.want {
				t.Errorf("HostedCAWarnings = %q, want %d lines", got, tc.want)
			}
		})
	}
}
