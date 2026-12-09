package sshconfig

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestBothKnownHostsFilesRefuseEachRevokedHostKeyForEveryServer(t *testing.T) {
	for _, revoked := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("%d revoked keys", revoked), func(t *testing.T) {
			lines := make([]string, revoked)
			for i := range lines {
				lines[i] = edLine(t)
			}
			var want string
			for _, line := range lines {
				want += "@revoked * " + keyOf(line) + "\n"
			}

			owner := newFixture(t)
			owner.add("web1", targetOf("ops@web1.example.test"))
			owner.revoked = lines
			if _, err := owner.write(); err != nil {
				t.Fatal(err)
			}
			if got := owner.knownHosts(); !strings.HasPrefix(got, want) || strings.Count(got, "@revoked") != revoked {
				t.Errorf("the owner's known_hosts is\n%s\nwant it to start with exactly %d @revoked lines\n%s", got, revoked, want)
			}

			agent := newAgentFixture(t)
			agent.host("web1", policydoc.Host{Target: "ops@web1.example.test"})
			agent.grants = []policydoc.Grant{routine("deploy", "web1", "", 0)}
			agent.revoked = lines
			if _, err := agent.write(); err != nil {
				t.Fatal(err)
			}
			if got := agent.knownHostsOf(); !strings.HasPrefix(got, want) || strings.Count(got, "@revoked") != revoked {
				t.Errorf("the agent's known_hosts is\n%s\nwant it to start with exactly %d @revoked lines\n%s", got, revoked, want)
			}
		})
	}
}
