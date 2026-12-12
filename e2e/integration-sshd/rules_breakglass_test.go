package integrationsshd

import (
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/fixture"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

const breakGlassOwner = "sshdowner"

func TestIntegrationSshdWithNoNetworkTheOwnerAndTheBreakGlassKeysLogIn(t *testing.T) {
	citier.Require(t)
	eachEnrollingRow(t, func(t *testing.T, r *rig) {
		if res := r.try(lab.Cmd{Argv: []string{"getent", "hosts", "example.com"}}); res.Exit == 0 {
			r.fatalf("the container resolves example.com to %s; want it cut off from DNS", res.Stdout)
		}
		keyFile, bg, err := fixture.NewKeyFile()
		if err != nil {
			t.Fatal(err)
		}
		strangerFile, _, err := fixture.NewKeyFile()
		if err != nil {
			t.Fatal(err)
		}
		emergency, stranger := fixture.Login{Key: keyFile}, fixture.Login{Key: strangerFile}
		const root = "sshdroot"
		owner := loginCase{name: "owner", ca: r.admin, principal: r.principal(fixture.Account), exit: exitLogin}
		keys := func(account string) {
			r.requireLogin("emergency-"+account, emergency, exitLogin, asAccount(account))
			r.requireLogin("stranger-"+account, stranger, exitRefused, asAccount(account))
		}

		v1 := r.land(fixture.Follows(r.land(), 2), fixture.BreakGlass("", bg))
		r.requireLogins(owner)
		keys("root")

		r.must(lab.Cmd{Argv: []string{"useradd", "--create-home", "--password", "*", "--shell", "/bin/sh", breakGlassOwner}})
		r.land(fixture.Follows(v1, 3), fixture.RootAccount(root), fixture.AdminPrincipals(root, r.principal(root)), fixture.BreakGlass(breakGlassOwner, bg))
		r.requireLogins(owner, loginCase{name: root, ca: r.admin, principal: r.principal(root), exit: exitLogin, session: []sessionOpt{asAccount(root)}})
		keys(breakGlassOwner)
	})
}
