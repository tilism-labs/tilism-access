package cmdtab

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestStatusJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism status --json`")
	if len(examples) != 4 {
		t.Fatalf("the status --json section holds %d json examples, want the full one, the one for an incomplete setup and the 2 of a device with no stored head", len(examples))
	}
	_, residual := noticesOf(hostreport.Refusal{Kind: hostreport.KindNetworkDenialResidual, Text: "the kernel cannot deny it"})
	web1 := web1Current()
	web1.InfoFindings = residual
	db1 := publish.ServerLine{Name: "db1", Listed: true, State: publish.StateNoReport, Tags: []string{}, HostKey: db1Print, PinKind: "first-use", ExpectedVersion: ptr(version13)}
	render, _ := noticesOf(hostreport.Refusal{Kind: "render", Subject: "deploy", Text: "a grant is left out"})
	app1 := web1Current()
	app1.Name, app1.Tags, app1.State, app1.Report = "app1", []string{"web", "db"}, publish.StateBehind, &publish.ReportFact{At: at(reportedAt), Applied: ptr(version12)}
	app1.LookFindings = render
	tests := []struct {
		name   string
		stored machine.Stored
		status publish.Status
		code   int
	}{
		{"the full document", machine.Stored{machine.Owner: machine.Done}, head13(app1, db1, web1), ExitDone},
		{"a machine that is not set up", nil, publish.Status{}, ExitDone},
		{"a device with no stored head whose service holds no version 1", machine.Stored{machine.Owner: machine.Done}, publish.Status{At: clockAt, Account: testAccount, Info: []string{"No policy is published yet, so there is no server to show."}}, ExitDone},
		{"a device with no stored head that could not ask its service", machine.Stored{machine.Owner: machine.Done}, publish.Status{At: clockAt, Account: testAccount, Unlearned: &publish.Unlearned{Reason: "The coordination service could not be asked for version 1 of your policy: down"}}, ExitLook},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := statusCall(t, tc.stored, &out, &out)
			c.flags = map[string][]string{"json": nil}
			c.Admin.Now = func() time.Time { return clockAt }
			err := statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return tc.status, nil })
			if code := exitCode(err, false); code != tc.code || out.String() != examples[i] {
				t.Errorf("status --json printed (exit %d, %v)\n%s\nand the example of cmd/tilism/JSON.md is\n%s", code, err, out.String(), examples[i])
			}
		})
	}
}
