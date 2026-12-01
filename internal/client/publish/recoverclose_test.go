package publish

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestCloseRecoveryMarksTheRecoveryDoneOnlyAtTheHeadOfADoneRecovery(t *testing.T) {
	t.Parallel()
	hash := func(b string) string { return "sha256:" + strings.Repeat(b, 64) }
	const macFP, glassFP = "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs", "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"
	adminCut := keys.RefusedCut{Field: keys.CutFieldAdmin, Label: "mac", Fingerprint: macFP}
	glassCut := keys.RefusedCut{Field: keys.CutFieldBreakGlass, Fingerprint: glassFP}
	tests := []struct {
		name          string
		devices       []string
		kind          string
		eachAlone     bool
		cuts          []keys.RefusedCut
		wantErr       error
		wantEachAlone bool
		wantCuts      string
	}{
		{name: "a done head ends the recovery and keeps its refused cuts beside the Done mark", devices: []string{"app"}, kind: signer.KindExec,
			cuts:     []keys.RefusedCut{adminCut, glassCut},
			wantCuts: `[{"field":"admin_keys","label":"mac","fingerprint":"` + macFP + `"},{"field":"break_glass","label":null,"fingerprint":"` + glassFP + `"}]`},
		{name: "a head that lacks this device's keys marks nothing", kind: signer.KindExec, wantErr: errCloseNotDone},
		{name: "a thief's head that replaced the lost admin key under its label and kept its read key marks nothing", devices: []string{"app", "mac-thief"},
			kind: signer.KindExec, wantErr: errCloseNotDone},
		{name: "a helper that signed the publish each on its own is reported", devices: []string{"app"}, kind: signer.KindExec, eachAlone: true,
			wantEachAlone: true, wantCuts: `[]`},
		{name: "a key file that signed the publish each on its own is not reported", devices: []string{"app"}, kind: signer.KindFile,
			eachAlone: true, wantCuts: `[]`},
		{name: "a refused cut of a removal's agents is no key of the document", devices: []string{"app"}, kind: signer.KindExec,
			cuts: []keys.RefusedCut{{Field: keys.CutFieldAgents}}, wantCuts: `[]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, r := newPhaseWorld(t), newRecovery(t)
			acct := keys.Account{Tenant: r.account.Tenant, URL: r.account.URL, Pin: r.account.Pin}
			before := keys.State{
				Tenant: acct.Tenant, CoordinatorURL: acct.URL, CoordinatorPin: acct.Pin, ReadKey: w.appRead,
				RecoveryLost: []string{w.mac}, RecoveryLostDevices: []string{"mac"}, RecoveryKept: []keys.KeptRecord{{ID: hash("6")}}, RecoveryDropCarry: true,
				Recovery: &keys.Recovery{
					Drops:      &keys.RecordedDrops{Version: 6, Hash: hash("1"), KeyList: hash("2"), Lines: hash("3"), Facts: hash("9"), Signed: true},
					Publish:    &keys.RecordedPublish{Version: 7, Hash: hash("4"), KeyList: hash("5"), EachAlone: tc.eachAlone},
					CutRefused: tc.cuts, Refused: []string{"db1"},
				},
			}
			if err := keys.Save(r.paths.Owner, before); err != nil {
				t.Fatal(err)
			}
			app := keys.Key{Label: "app", Pub: w.app, Signer: signer.Config{Kind: tc.kind}}
			run := appRecoverRun{paths: r.paths, acct: acct, own: keys.AppRecoveryKeys{Admin: app}}
			s := r.state(t)
			report, err := Publisher{Admin: r.admin}.closeRecovery(t.Context(), run, appChoice{head: w.head(tc.devices...)}, &s)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("closeRecovery = %v, want %v", err, tc.wantErr)
			}
			saved := r.state(t)
			if tc.wantErr != nil {
				if saved.Recovery.Done || len(saved.RecoveryKept) != 1 || r.mode(t) == machine.Done {
					t.Errorf("the refused close left the record %+v, the kept IDs %v and the mode %v, want them as they were", saved.Recovery, saved.RecoveryKept, r.mode(t))
				}
				return
			}
			marks := keys.Recovery{CutRefused: tc.cuts, Refused: []string{"db1"}, Done: true}
			if saved.Recovery == nil || !slices.Equal(saved.Recovery.CutRefused, marks.CutRefused) || !slices.Equal(saved.Recovery.Refused, marks.Refused) ||
				!saved.Recovery.Done || saved.Recovery.Drops != nil || saved.Recovery.Publish != nil {
				t.Errorf("the saved record is %+v, want only the marks %+v", saved.Recovery, marks)
			}
			if saved.RecoveryKept != nil || saved.ChoiceRecorded() || saved.RecoveryDropCarry || r.mode(t) != machine.Done {
				t.Errorf("the close kept the IDs %v, the choice %v and the --drop-carry %v with the mode %v, want none of them and a done mode",
					saved.RecoveryKept, saved.ChoiceRecorded(), saved.RecoveryDropCarry, r.mode(t))
			}
			if report.EachAlone != tc.wantEachAlone {
				t.Errorf("the report's EachAlone = %v, want %v", report.EachAlone, tc.wantEachAlone)
			}
			var out bytes.Buffer
			if err := (appFront{out: &out, app: app, acct: acct}).done(report); err != nil {
				t.Fatal(err)
			}
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var cuts bytes.Buffer
			if err := json.Compact(&cuts, doc["cut_refused"]); err != nil {
				t.Fatal(err)
			}
			if cuts.String() != tc.wantCuts || string(doc["posted"]) != "false" || string(doc["waiting_for"]) != "[]" || string(doc["stop"]) != "null" {
				t.Errorf("the done document is\n%s\nwant cut_refused %s, posted false, no wait and no stop", out.String(), tc.wantCuts)
			}
		})
	}
}

func TestAnAppRecoveryCutBetweenTheDoneMarkAndTheDoneModeClosesAgainWhenTheRerunNamesALostDevice(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAppsKeys, withoutThePhone)
	a.lost = nil
	if err := a.run(t); err != nil {
		t.Fatalf("the run = %v, want exit 0", err)
	}
	if err := machine.SetState(a.paths.Mode, machine.Owner, machine.Started); err != nil {
		t.Fatal(err)
	}
	a.stdout.Reset()
	a.lost = []string{"phone"}
	if err := a.run(t); err != nil || a.stdout.String() != a.wantDoc(t, nil) || a.mode(t) != machine.Done {
		t.Errorf("the rerun = %v with the mode %v and printed\n%s\nwant exit 0, a done mode and\n%s", err, a.mode(t), a.stdout, a.wantDoc(t, nil))
	}
}

func withoutThePhone(d *policydoc.Doc) {
	withoutAdmin(d, "phone")
	d.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeysSlice(*d), func(k policydoc.ReadKey) bool { return k.Device == "phone" })...)
}

func TestTheAppsRecoveryThatFindsItsKeysAtTheHeadEndsDoneAndARerunPrintsTheDoneDocumentWithNoCall(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAppsKeys, withoutThePhone)
	a.lost = nil
	if err := a.run(t); err != nil {
		t.Fatalf("the run = %v, want exit 0", err)
	}
	s := a.state(t)
	if want := a.wantDoc(t, nil); a.stdout.String() != want || s.Recovery == nil || !s.Recovery.Done || a.mode(t) != machine.Done {
		t.Fatalf("the run printed\n%s\nwith the record %+v and the mode %v, want\n%s\nthe Done mark and a done mode", a.stdout, s.Recovery, a.mode(t), want)
	}
	s.Recovery.CutRefused = []keys.RefusedCut{{Field: keys.CutFieldAdmin, Label: "mac", Fingerprint: "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"}}
	if err := keys.Save(a.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	want := a.wantDoc(t, func(d *recoverAppDoc) { d.CutRefused = cutRefusedDoc(s.Recovery.CutRefused) })
	a.stdout.Reset()
	asked, calls := a.old.countAsks(t), a.helperCalls(t)
	if err := a.run(t); err != nil || a.stdout.String() != want {
		t.Errorf("the rerun = %v and printed\n%s\nwant exit 0 and\n%s", err, a.stdout, want)
	}
	if got, helped := asked(), a.helperCalls(t)-calls; got != 0 || helped != 0 {
		t.Errorf("the rerun asked the passphrase %d times and the helpers %d times, want neither", got, helped)
	}
}
