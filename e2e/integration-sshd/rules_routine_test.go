package integrationsshd

import (
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

const (
	routineCommand = "/bin/echo routine-forced"
	routineOutput  = "routine-forced"
	elsewhere      = "192.0.2.0/24"
	loopback       = "127.0.0.0/8"
)

func TestIntegrationSshdARoutineCertificateRunsOnlyItsForcedCommandAndOnlyFromItsSourceAddress(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		r.land(fixture.RoutineCA(r.routine.PublicKey()), fixture.RoutinePrincipals(fixture.Account, r.principal(fixture.RoutineAccount)))
		id := running("id", "-u")

		forced := r.routineLogin("", routineCommand)
		if got := r.loginAs("forced", forced, false, id); got.Exit != exitLogin || strings.TrimSpace(string(got.Stdout)) != routineOutput {
			r.fatalf("asking for `id -u` with the forced-command certificate exited %d with output %q, want exit 0 and %q:\n%s",
				got.Exit, got.Stdout, routineOutput, got.Combined())
		}

		r.requireLogin("elsewhere", r.routineLogin(elsewhere, routineCommand), exitRefused, id)

		covered := r.routineLogin(loopback, routineCommand)
		r.requireLogin("loopback", covered, exitLogin, id)
		r.requireListing(covered, []string{"force-command " + routineCommand, "source-address " + loopback}, []string{fixture.PermitPty})
	})
}

func (r *rig) routineLogin(from, command string) fixture.Login {
	r.t.Helper()
	l, err := fixture.RoutineLogin(r.routine, r.server, r.now, from, command)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

func (h *host) requireListing(l fixture.Login, critical, extensions []string) {
	h.t.Helper()
	const path = "/root/integration-sshd-listing-cert.pub"
	h.put(lab.File{Path: path, Data: l.Cert, Mode: 0o644})
	listing := string(h.must(lab.Cmd{Argv: []string{"ssh-keygen", "-L", "-f", path}}))
	var gotCritical, gotExtensions []string
	var section *[]string
	for line := range strings.Lines(listing) {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "Critical Options:"):
			section = &gotCritical
		case strings.HasPrefix(line, "Extensions:"):
			section = &gotExtensions
		case section != nil && line != "":
			*section = append(*section, line)
		}
	}
	slices.Sort(gotCritical)
	slices.Sort(critical)
	if !slices.Equal(gotCritical, critical) || !slices.Equal(gotExtensions, extensions) {
		h.fatalf("ssh-keygen -L lists the critical options %q and the extensions %q, want %q and %q:\n%s", gotCritical, gotExtensions, critical, extensions, listing)
	}
}
