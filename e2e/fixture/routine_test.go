package fixture

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/routinecert"
)

func TestRoutineLoginIsTheCertificateThatTheRoutineCheckAccepts(t *testing.T) {
	ca, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, c := range []struct{ name, from, command string }{
		{name: "no options"},
		{name: "forced command", command: "/bin/echo routine-forced"},
		{name: "both options", from: "192.0.2.0/24", command: "/bin/echo routine-forced"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := issueRoutine(ca, "integration-sshd-web", now, c.from, c.command)
			if err != nil {
				t.Fatal(err)
			}
			if err := routinecert.Check(r.head, Tenant, r.ask, r.cert, now); err != nil {
				t.Fatal(err)
			}
			for option, want := range map[string]string{"source-address": c.from, "force-command": c.command} {
				if got, ok := r.cert.CriticalOptions[option]; ok != (want != "") || got != want {
					t.Errorf("critical option %s is %q (present %t), want %q", option, got, ok, want)
				}
			}
			if len(r.cert.Extensions) != 1 {
				t.Errorf("the extensions are %v, want permit-pty alone", r.cert.Extensions)
			}
		})
	}
}
