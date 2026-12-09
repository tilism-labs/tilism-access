package repocheck

import (
	"fmt"
	"slices"
	"testing"
)

const svcPkg = "github.com/tilism-labs/tilism-access/pkg/svc"

// serviceFences keep the client's Service in 1 owner. Only the pin of a join token, a device token, an account or a
// sign-up's --pin takes its root from the handshake ([svc.FromToken]), and any other CA pin keeps the root of a signed
// document or a file that a root wrote.
var serviceFences = fenceTable{
	"svc.FromToken": {pkg: svcPkg, sites: map[string]string{
		"pkg/agentdoc/token.go TokenAccount":                      "reads the pin of an account's words, which may be a CA pin, for keys.AccountOf and the tokens' reader",
		"internal/client/keys/account.go Account.Service":         "the 1 owner of the client's Service",
		"internal/client/keys/signupforms.go signUpService":       "the service that init owner --service and --pin name, in the terminal's sign-up and the app's begin and its run file, before any account exists for Account.Service to read",
		"internal/client/publish/joinsignin.go signinJoinService": "the service that a sign-in join's begin was confirmed at, before any account exists on the device for Account.Service to read",
		"internal/host/cmd/join.go join":                          "holds root's --pin of a server join to svc's grammar; a ca-sha256 pin's root is the coordinator's handshake (policydoc.md, \"Checking a pin\")",
		"internal/host/syncd/join.go joinRelay.client":            "dials the coordinator that root's message 1 names; a ca-sha256 pin's root is that coordinator's handshake (policydoc.md, \"Checking a pin\")",
	}},
	"svc.New": {pkg: svcPkg, under: "internal/client/", sites: map[string]string{
		"internal/client/coordinator/agenttest/agenttest.go New": "a fake coordinator, whose pin is its test certificate's leaf pin",
		"internal/client/audit/audittest/audittest.go Start":     "a fake coordinator for the audit run, whose pin is its test certificate's leaf pin",
		"internal/client/enrol/enroll.go NewAnchor":              "the host's anchor at the URL that host add's --service gives, with the pin and the root of the signed policy that CoordinatorRoot checked",
	}},
}

func TestTheClientMakesItsServiceThroughAccountService(t *testing.T) {
	checkFences(t, serviceFences, func(u processUse, site string) string {
		return fmt.Sprintf("%s: keys.Account.Service is the 1 owner of the client's coordination Service, so a client file does not use %s. Call Account.Service (agentdir.Record.CoordinatorService for agent.json), or add %q to the fence's sites with the reason that it can't", u, u.Name, site)
	})
}

func TestTheServiceRuleCatchesWhatItNames(t *testing.T) {
	rows := []struct {
		rel, src string
		want     []string
	}{
		{"internal/client/x/x.go", `package p; import "github.com/tilism-labs/tilism-access/pkg/svc"; func f() { _, _ = svc.New("", "", "", "") }`, []string{"internal/client/x/x.go:1: svc.New in f"}},
		{"cmd/x/x.go", `package p; import s "github.com/tilism-labs/tilism-access/pkg/svc"; var f = s.FromToken`, []string{"cmd/x/x.go:1: svc.FromToken in package scope"}},
		{"internal/host/x/x.go", `package p; import "github.com/tilism-labs/tilism-access/pkg/svc"; func f() { _, _ = svc.New("", "", "", "") }`, nil},
	}
	for _, r := range rows {
		t.Run(r.rel+" "+r.src, func(t *testing.T) {
			uses, err := fencedUsesOf(serviceFences, r.rel, []byte(r.src))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, u := range uses {
				got = append(got, u.String())
			}
			if !slices.Equal(got, r.want) {
				t.Errorf("got %q, want %q", got, r.want)
			}
		})
	}
}
