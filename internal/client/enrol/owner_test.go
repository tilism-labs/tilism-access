package enrol

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/sshconfig"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestOwnerConfigOpensASessionOnlyForAServerThatHasABlock(t *testing.T) {
	dir, err := os.MkdirTemp("", "p") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	exe := filepath.Join(dir, "ensure-stub")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs, in its own temporary directory
		t.Fatal(err)
	}
	key := enroltest.Line(enroltest.NewSigner(t).PublicKey())
	entries, err := policydoc.NewEntries(
		policydoc.Entry[policydoc.Host]{Name: "web1", Value: policydoc.Host{Target: "ops@127.0.0.1"}},
		policydoc.Entry[policydoc.Host]{Name: "web2"},
		policydoc.Entry[policydoc.Host]{Name: "web3", Value: policydoc.Host{Target: "ops@127.0.0.1"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	pins := hosts.Hosts{
		"web1": {Key: key, ReportKey: enroltest.Line(enroltest.NewSigner(t).PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1},
		"web2": {Key: enroltest.Line(enroltest.NewSigner(t).PublicKey()), ReportKey: enroltest.Line(enroltest.NewSigner(t).PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1},
	}
	config, err := WriteOwnerConfig(sshconfig.Input{State: filepath.Join(dir, "s"), Exe: exe, Head: policydoc.Doc{Hosts: entries}, Hosts: pins})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		config OwnerConfig
		server string
		want   string
		is     error
	}{
		{name: "a server that has a block", config: config, server: "web1"},
		{name: "a config that was never written", config: OwnerConfig{}, server: "web1", is: ErrNoOwnerBlock, want: "lists no server"},
		{name: "a server that the head does not list", config: config, server: "web9", is: ErrNoOwnerBlock, want: "lists no server"},
		{name: "a server with no target", config: config, server: "web2", is: ErrNoOwnerBlock, want: "no target in the policy"},
		{name: "a server that this device did not pin", config: config, server: "web3", is: ErrNoOwnerBlock, want: "not pinned on this device"},
		{name: "a name that is no server name", config: config, server: "-oProxyCommand=x", want: "not a server name"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session, err := tc.config.Open(nil, tc.server)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Open(%q) = %v, want a session", tc.server, err)
			case tc.want == "":
				if err := session.Close(); err != nil {
					t.Errorf("Close = %v, want nil: an owner session holds no directory", err)
				}
				return
			case err == nil:
				t.Fatalf("Open(%q) succeeded, want a refusal with %q", tc.server, tc.want)
			case tc.is != nil && !errors.Is(err, tc.is), !strings.Contains(err.Error(), tc.want):
				t.Fatalf("Open(%q) = %v, want %v and %q", tc.server, err, tc.is, tc.want)
			}
		})
	}
}
