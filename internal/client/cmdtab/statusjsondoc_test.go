package cmdtab

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestStatusJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism status --json`")
	if len(examples) != 8 {
		t.Fatalf("the status --json section holds %d json examples, want the full one, the one for an incomplete setup, the 2 of a device with no stored head, the 2 of rule 15 and the not-known and removed ones of rule 17", len(examples))
	}
	_, residual := noticesOf(hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: "the kernel cannot deny it"})
	web1 := web1Current()
	web1.InfoFindings, web1.CAReady = residual, true
	db1 := publish.ServerLine{Name: "db1", Listed: true, State: publish.StateNoReport, Tags: []string{}, HostKey: db1Print, PinKind: "first-use", ExpectedVersion: ptr(version13)}
	render, _ := noticesOf(hostreport.Refusal{Kind: "render", Subject: "deploy", Text: "a grant is left out"})
	app1 := web1Current()
	app1.Name, app1.Tags, app1.State, app1.Report = "app1", []string{"web", "db"}, publish.StateBehind, &publish.ReportFact{At: at(reportedAt), Applied: ptr(version12)}
	app1.LookFindings = render
	full := head13(app1, db1, web1)
	full.SignIns, full.SignIn, full.Console = exampleSignIns(), exampleSignInList(), "https://console.example.com"
	full.RoutineCA = &publish.RoutineCA{Operator: publish.CAOperatorVendor}
	full.SignOuts, full.SignOutsListed = []publish.SignOut{{At: at("2027-01-15T07:52:00Z"), SessionID: "0123456789abcdef0123456789abcdef",
		SessionEnd: ownerchange.SessionEnd{ByKey: phonePrint, BySession: "fedcba9876543210fedcba9876543210"}}}, true
	removed := publish.Status{
		At: clockAt, Account: testAccount,
		Head: &publish.Head{Version: 14, Hash: "sha256:8cd308efdada4ef57b54737956bcf0e17b3ae983ff6b57ed3fd4a6501db80d88", Admins: []publish.Admin{{Label: "phone", Fingerprint: phonePrint}}},
		Servers: []publish.ServerLine{{Name: "db1", Listed: true, State: publish.StateBehind, Tags: []string{}, HostKey: db1Print, PinKind: "first-use", ExpectedVersion: ptr(uint64(14)),
			Report: &publish.ReportFact{At: at(reportedAt), Applied: ptr(version13)}}},
		Restore:        []publish.RestoreItem{{ID: "servers", Name: ptr("db1")}, {ID: "devices", Name: ptr("ipad")}, {ID: "agents", Name: ptr("backup")}},
		SignIn:         &publish.SignInList{},
		RoutineCA:      &publish.RoutineCA{Operator: publish.CAOperatorNone},
		SignOutsListed: true,
	}
	tests := []struct {
		name       string
		stored     machine.Stored
		recovering bool
		status     publish.Status
		code       int
	}{
		{"the full document", machine.Stored{machine.Owner: machine.Done}, false, full, ExitDone},
		{"a machine that is not set up", nil, false, publish.Status{}, ExitDone},
		{"a device with no stored head whose service holds no version 1", machine.Stored{machine.Owner: machine.Done}, false, publish.Status{At: clockAt, Account: testAccount, Info: []string{"No policy is published yet, so there is no server to show."}}, ExitDone},
		{"a device with no stored head that could not ask its service", machine.Stored{machine.Owner: machine.Done}, false, publish.Status{At: clockAt, Account: testAccount, Unlearned: &publish.Unlearned{Reason: "The coordination service could not be asked for version 1 of your policy: down"}}, ExitLook},
		{"a device whose removal landed, with the checklist that it left", machine.Stored{machine.Owner: machine.Done}, false, removed, ExitDone},
		{"a device whose owner mode an unfinished recovery started", machine.Stored{machine.Owner: machine.Started}, true, publish.Status{}, ExitDone},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := statusCall(t, tc.stored, &out, &out)
			c.flags = map[string][]string{"json": nil}
			c.Admin.Now = func() time.Time { return clockAt }
			if tc.recovering {
				paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
				if err != nil {
					t.Fatal(err)
				}
				s, err := keys.Load(paths.Owner)
				if err != nil {
					t.Fatal(err)
				}
				s.RecoveryForm, s.RecoveryKept = keys.RecoveryFormApp, []keys.KeptRecord{{ID: headHash}}
				if err := keys.Save(paths.Owner, s); err != nil {
					t.Fatal(err)
				}
			}
			err := statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return tc.status, nil })
			if code := exitCode(err, false); code != tc.code || out.String() != examples[i] {
				t.Errorf("status --json printed (exit %d, %v)\n%s\nand the example of cmd/tilism/JSON.md is\n%s", code, err, out.String(), examples[i])
			}
		})
	}
}
