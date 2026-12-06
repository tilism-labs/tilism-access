package cmdtab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const (
	checkedAt  = "2027-01-15T08:00:00Z"
	headHash   = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	macPrint   = "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs"
	phonePrint = "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI"
	web1Print  = "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q"
	db1Print   = "SHA256:NcKPfqzVsQqfON4VscEDYyaPCHL8jrqeX7RgV06KS8E"
	reportedAt = "2027-01-15T07:58:00Z"
	staleAt    = "2027-01-14T07:58:00Z"
	version13  = uint64(13)
	version12  = uint64(12)
)

var clockAt = time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)

var testAccount = keys.Account{Tenant: "123e4567-e89b-42d3-a456-426614174000", URL: "https://coordinator.example.com:8443", Pin: headHash}

const accountDoc = `{"tenant":"123e4567-e89b-42d3-a456-426614174000","service":"https://coordinator.example.com:8443","pin":"` + headHash + `"}`

func head13(servers ...publish.ServerLine) publish.Status {
	return publish.Status{
		At: clockAt, Account: testAccount, Head: &publish.Head{Version: 13, Hash: headHash, Admins: []publish.Admin{{Label: "mac", Fingerprint: macPrint}, {Label: "phone", Fingerprint: phonePrint}}},
		Servers: servers,
	}
}

func exampleSignIns() []publish.SignIn {
	return []publish.SignIn{
		{At: at("2027-01-15T07:40:00Z"), SessionID: "5e5510115e5510115e5510115e551011", Readable: true, SignIn: ownerchange.SignIn{Method: "github", Identity: "@octocat", MethodID: "0123456789abcdef0123456789abcdef"}},
		{At: at("2027-01-14T21:05:00Z"), SessionID: "5e5510225e5510225e5510225e551022"},
	}
}

func exampleSignInList() *publish.SignInList {
	return &publish.SignInList{Listed: true, ProvidersOn: true, Warning: true, Methods: []publish.SignInMethod{
		{ID: strings.Repeat("a", 32), Kind: "google", Email: "owner@example.com", Status: publish.MethodSigned, SignedBy: "mac", SignedByKey: macPrint, AddedAt: at("2027-01-10T09:00:00Z")},
		{ID: strings.Repeat("b", 32), Kind: "github", Login: "octocat", Status: publish.MethodSignUp, AddedAt: at("2026-12-01T10:00:00Z")},
		{ID: strings.Repeat("c", 32), Kind: "passkey", PasskeyLabel: "Laptop", Status: publish.MethodUnsigned, AddedAt: at("2027-01-14T21:00:00Z")},
	}}
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func web1Current() publish.ServerLine {
	return publish.ServerLine{
		Name: "web1", Listed: true, State: publish.StateCurrent, Tags: []string{"web"}, HostKey: web1Print, PinKind: "host-cert",
		ExpectedVersion: ptr(version13), Report: &publish.ReportFact{At: at(reportedAt), Applied: ptr(version13)},
	}
}

func ptr[T any](v T) *T { return &v }

func noticesOf(notices ...hostreport.Refusal) (looks, info []enrol.Finding) {
	return enrol.FindingSet(hostreport.AppliedReport{Refused: bundle.NewList(notices...)})
}

func compact(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(s)); err != nil {
		t.Fatalf("%q is not JSON: %v", s, err)
	}
	return b.String() + "\n"
}

func runStatusJSON(t *testing.T, s publish.Status, readErr error) (code int, stdout string, err error) {
	t.Helper()
	var out bytes.Buffer
	c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, &out, &out)
	c.flags = map[string][]string{"json": nil}
	err = statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return s, readErr })
	return exitCode(err, false), out.String(), err
}

func TestStatusJSONPrintsTheDocumentOfWhatStatusDecided(t *testing.T) {
	unverifiable := publish.ServerLine{Name: "db1", Listed: true, State: publish.StateUnverifiable, Tags: []string{}, HostKey: db1Print, PinKind: "first-use", ExpectedVersion: ptr(version13),
		Look: []string{"unverifiable: it is not signed by a key that is trusted for it"}}
	stale := web1Current()
	stale.State, stale.Report = publish.StateStale, &publish.ReportFact{At: at(staleAt), Applied: ptr(version12)}
	stale.Look = []string{"not reporting since " + staleAt}
	unlisted := publish.ServerLine{Name: "web9", Look: []string{"not a server of the policy (version 13)"}, Tags: []string{}}
	unrecorded := publish.ServerLine{Name: "db1", Listed: true, State: publish.StateUnconfirmed, Tags: []string{}, ExpectedVersion: ptr(version13),
		Report: &publish.ReportFact{At: at(reportedAt), Applied: ptr(version13)}}

	withChecklist := head13()
	withChecklist.Removing = &publish.Removing{Label: "mac", Keep: []string{"ipad"}}
	withChecklist.Restore = []publish.RestoreItem{{ID: "servers", Name: ptr("db1")}, {ID: "ca"}}
	withRetired := head13()
	withRetired.Retired = []publish.RetiredDir{
		{Dir: "/home/me/.config/tilism/owner-retired-20261123T110800Z", Since: time.Date(2026, 11, 23, 11, 8, 0, 0, time.UTC), Removable: true},
		{Dir: "/home/me/.config/tilism/owner-retired-20261124T090000Z", Since: time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)},
	}
	signInsUnlisted := head13()
	signInsUnlisted.SignInsUnlisted = "The coordination service didn't list the sign-ins: down"
	web1Ready := web1Current()
	web1Ready.CAReady = true
	web1Signs := head13(web1Ready)
	web1Signs.RoutineCA = &publish.RoutineCA{Operator: publish.CAOperatorServer, Server: "web1"}
	vendorSigns, unnamedSigns := head13(), head13()
	vendorSigns.RoutineCA = &publish.RoutineCA{Operator: publish.CAOperatorVendor}
	unnamedSigns.RoutineCA = &publish.RoutineCA{Operator: publish.CAOperatorUnknown}

	headDoc := func(servers, routineCA string) string {
		return `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":` + servers + `,` +
			`"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},` +
			`"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":` + routineCA + `,"stop":null}`
	}
	tests := []struct {
		name   string
		status publish.Status
		want   string
	}{
		{"a server that is current", head13(web1Current()), `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"web1","tags":["web"],"host_key":"` + web1Print + `","pin":"host-cert","state":"current","expected_version":13,` +
			`"report":{"reported_at":"` + reportedAt + `","applied_version":13},"looks":[],"info":[],"ca_ready":false}],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a report that did not verify is no report", head13(unverifiable), `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"db1","tags":[],"host_key":"` + db1Print + `","pin":"first-use","state":"unverifiable","expected_version":13,"report":null,"looks":[],"info":[],"ca_ready":false}],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a server that is stale still prints the document, with its older report", head13(stale), `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"web1","tags":["web"],"host_key":"` + web1Print + `","pin":"host-cert","state":"stale","expected_version":13,` +
			`"report":{"reported_at":"` + staleAt + `","applied_version":12},"looks":[],"info":[],"ca_ready":false}],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a HOST that was asked for and is not in the head is dropped", head13(unlisted), `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a server that this device holds no pin for says none, and no key", head13(unrecorded), `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"db1","tags":[],"host_key":"","pin":"none","state":"unconfirmed","expected_version":13,` +
			`"report":{"reported_at":"` + reportedAt + `","applied_version":13},"looks":[],"info":[],"ca_ready":false}],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a removal that this device records and the checklist that it leaves", withChecklist, `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,` +
			`"recovery":null,"removing":{"label":"mac","keep":["ipad"]},"restore":[{"id":"servers","name":"db1"},{"id":"ca","name":null}],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"the retired state directories, each with the time in its name", withRetired, `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],` +
			`"retired":[{"dir":"/home/me/.config/tilism/owner-retired-20261123T110800Z","since":"2026-11-23T11:08:00Z","removable":true},` +
			`{"dir":"/home/me/.config/tilism/owner-retired-20261124T090000Z","since":"2026-11-24T09:00:00Z","removable":false}],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"sign-ins that the service didn't list are null", signInsUnlisted, `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],` +
			`"retired":[],"sign_ins":{"listed":false,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
		{"a server that holds the routine CA, and a server that ca host would take", web1Signs, headDoc(`[{"name":"web1","tags":["web"],"host_key":"`+web1Print+`","pin":"host-cert","state":"current","expected_version":13,`+
			`"report":{"reported_at":"`+reportedAt+`","applied_version":13},"looks":[],"info":[],"ca_ready":true}]`, `{"operator":"server","server":"web1"}`)},
		{"the vendor holds the routine CA", vendorSigns, headDoc(`[]`, `{"operator":"vendor","server":null}`)},
		{"a routine CA that no server of the head holds names no signer", unnamedSigns, headDoc(`[]`, `{"operator":"unknown","server":null}`)},
		{"an account that published no policy", publish.Status{At: clockAt, Account: testAccount, Info: []string{"No policy is published yet, so there is no server to show."}},
			`{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":false,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, err := runStatusJSON(t, tc.status, nil)
			if want := compact(t, tc.want); code != ExitDone || out != want {
				t.Errorf("status --json = %d (%v), stdout\n%s\nwant 0 and\n%s", code, err, out, want)
			}
		})
	}
}

func TestStatusJSONExits(t *testing.T) {
	notSetUp := `{"v":2,"set_up":false,"account":null,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":null,"sign_in":null,"console":null,"sign_outs":null,"routine_ca":null,"stop":null}`
	lapsedDoc := `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":["republish"],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":false,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`
	lapsed := head13(web1Current())
	lapsed.Expired = "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."
	// A lapsed head prints a null policy, so its document lists no retired directory whatever status found.
	lapsed.Retired = []publish.RetiredDir{{Dir: "/home/me/.config/tilism/owner-retired-20261123T110800Z", Removable: true}}
	lapsedRemoving := lapsed
	lapsedRemoving.Removing = &publish.Removing{Label: "mac"}
	lapsedRemovingDoc := strings.Replace(lapsedDoc, `"removing":null`, `"removing":{"label":"mac","keep":[]}`, 1)
	unrecorded := head13()
	unrecorded.Head.Version = 1
	unrecordedDoc := `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":{"version":1,"hash":"` + headHash + `"},` +
		`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":true,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`
	unlearned := func(cannotVerify bool, reason string) publish.Status {
		return publish.Status{At: clockAt, Account: testAccount, Notes: []string{reason}, Unlearned: &publish.Unlearned{CannotVerify: cannotVerify, Reason: reason}}
	}
	waitsDoc := func(retry string) string {
		return `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":["follow"],"retry":"` + retry + `","recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":false,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`
	}
	owner := machine.Stored{machine.Owner: machine.Done}
	tests := []struct {
		name    string
		stored  machine.Stored
		garbled bool
		status  publish.Status
		readErr error
		code    int
		stdout  string
		says    string
	}{
		{name: "a machine with no mode", code: ExitDone, stdout: notSetUp},
		{name: "an owner setup that did not finish", stored: machine.Stored{machine.Owner: machine.Started}, code: ExitDone, stdout: notSetUp},
		{name: "a head that lapsed", stored: machine.Stored{machine.Owner: machine.Done}, status: lapsed, code: ExitLook, stdout: lapsedDoc, says: "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."},
		{name: "a head that lapsed while a removal is held", stored: machine.Stored{machine.Owner: machine.Done}, status: lapsedRemoving, code: ExitLook, stdout: lapsedRemovingDoc, says: "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."},
		{name: "a version 1 that the service holds and this device has not recorded", stored: owner, status: unrecorded, code: ExitDone, stdout: unrecordedDoc},
		{name: "a service that could not be asked", stored: owner, status: unlearned(false, "The coordination service could not be asked for version 1 of your policy: down"),
			code: ExitLook, stdout: waitsDoc("service"), says: "could not be asked for version 1 of your policy: down"},
		{name: "a signature that could not be checked to a verdict", stored: owner, status: unlearned(true, "Version 1 of your policy could not be checked: no ssh-keygen"),
			code: ExitLook, stdout: waitsDoc("cannot-verify"), says: "could not be checked: no ssh-keygen"},
		{name: "another command holds the lock", stored: machine.Stored{machine.Owner: machine.Done}, readErr: fmt.Errorf("the owner state: %w", localstate.ErrBusy), code: ExitBusy, says: localstate.ErrBusy.Error()},
		{name: "the read key is locked", stored: machine.Stored{machine.Owner: machine.Done}, readErr: fmt.Errorf("the read key: %w", keys.ErrReadKeyLocked), code: ExitLocked, says: keys.ErrReadKeyLocked.Error()},
		{name: "a HOST that is no host name", stored: machine.Stored{machine.Owner: machine.Done}, readErr: &publish.UsageError{Err: errors.New("X is not a host name in lower case")}, code: ExitUsage, says: "X is not a host name"},
		{name: "a failure of the service", stored: machine.Stored{machine.Owner: machine.Done}, readErr: errors.New("the head policy can't be followed"), code: ExitFailed, says: "the head policy can't be followed"},
		{name: "a mode file that can't be read", garbled: true, code: ExitFailed, says: "mode"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := statusCall(t, tc.stored, &out, &out)
			c.flags = map[string][]string{"json": nil}
			c.Admin.Now = func() time.Time { return clockAt }
			if tc.garbled {
				paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(paths.Mode), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(paths.Mode, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(context.Context, *Call) (publish.Status, error) { return tc.status, tc.readErr }
			if tc.stored[machine.Owner] != machine.Done {
				read = func(context.Context, *Call) (publish.Status, error) {
					t.Error("status --json read the owner section of a machine that is no finished owner setup")
					return publish.Status{}, nil
				}
			}
			err := statusWith(t.Context(), c, read)
			if code := exitCode(err, false); code != tc.code || out.String() != compactOrNone(t, tc.stdout) || !strings.Contains(errText(err), tc.says) || (tc.says != "" && strings.Contains(errText(err), "\n")) {
				t.Errorf("status --json = %d (%v), stdout %q, want %d, stdout %q and an error that says %q in 1 line", code, err, out.String(), tc.code, tc.stdout, tc.says)
			}
		})
	}
}

func TestStatusJSONNamesTheKeptPair(t *testing.T) {
	const keptID = "c-9f86d081884c7d659a2feaa0c55ad015"
	kept := func(refused changes.Refusal) *publish.KeptChange {
		return &publish.KeptChange{ID: keptID, Version: 1, Hash: headHash, Refused: refused}
	}
	noPolicy := func(k *publish.KeptChange) publish.Status {
		return publish.Status{At: clockAt, Account: testAccount, Kept: k}
	}
	lapsed := noPolicy(kept(changes.RefusedFinal))
	lapsed.Expired = "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."
	document := func(kept, waiting string) string {
		return `{"v":2,"set_up":true,"account":` + accountDoc + `,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":` + kept + `,"waiting_for":` + waiting + `,"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":{"listed":false,"entries":[]},"sign_in":{"listed":false,"providers_on":null,"methods":[],"warning":false},"console":null,"sign_outs":{"listed":false,"entries":[]},"routine_ca":null,"stop":null}`
	}
	pair := func(refused string) string {
		return `{"id":"` + keptID + `","version":1,"hash":"` + headHash + `","refused":` + refused + `}`
	}
	tests := []struct {
		name   string
		status publish.Status
		code   int
		want   string
	}{
		{"a pair that no refusal has reached", noPolicy(kept(changes.NotRefused)), ExitDone, document(pair("null"), "[]")},
		{"a pair that was refused for good", noPolicy(kept(changes.RefusedFinal)), ExitDone, document(pair(`"final"`), "[]")},
		{"a pair that was refused and is sent again", noPolicy(kept(changes.RefusedRetrying)), ExitDone, document(pair(`"retrying"`), "[]")},
		{"a pair at a head that lapsed", lapsed, ExitLook, document(pair(`"final"`), `["republish"]`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, err := runStatusJSON(t, tc.status, nil)
			if want := compact(t, tc.want); code != tc.code || out != want {
				t.Errorf("status --json = %d (%v), stdout\n%s\nwant %d and\n%s", code, err, out, tc.code, want)
			}
		})
	}
}

func compactOrNone(t *testing.T, s string) string {
	if s == "" {
		return ""
	}
	return compact(t, s)
}

func TestStatusEndsAtTheRemovedStopOnlyForARemoval(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism status --json`")
	if len(examples) == 0 {
		t.Fatal("the status --json section holds no json example, and its last is the removed one of rule 17")
	}
	removedDoc := examples[len(examples)-1]
	tests := []struct {
		name    string
		readErr error
		removed bool
	}{
		{"a removal", fmt.Errorf("the head policy could not be followed: %w", coordinator.ErrRemoved), true},
		{"an unauthenticated refusal", connect.NewError(connect.CodeUnauthenticated, "bad token"), false},
		{"a permission_denied that names Removed and that no body of the service's made", connect.NewError(connect.CodePermissionDenied, "Removed"), false},
	}
	for _, tc := range tests {
		for _, form := range []struct {
			name string
			json bool
		}{{"text", false}, {"json", true}} {
			t.Run(tc.name+", "+form.name, func(t *testing.T) {
				var out bytes.Buffer
				c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, &out, &out)
				c.Admin.Now = func() time.Time { return clockAt }
				if form.json {
					c.flags = map[string][]string{"json": nil}
				}
				err := statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return publish.Status{}, tc.readErr })
				wantOut := ""
				if tc.removed && form.json {
					wantOut = removedDoc
				}
				if code := exitCode(err, false); code != ExitFailed || out.String() != wantOut || (errText(err) == coordinator.ErrRemoved.Error()) != tc.removed {
					t.Errorf("status = %d (%v), stdout %q, want exit 1, stdout %q and the removed line only for a removal", code, err, out.String(), wantOut)
				}
			})
		}
	}
}

func TestStatusJSONIsOfferedByTheCommandTable(t *testing.T) {
	var out, errOut bytes.Buffer
	c := statusCall(t, nil, &out, &errOut)
	c.Admin.Now = func() time.Time { return clockAt }
	env := Env{Machine: c.Machine, Admin: c.Admin, Stdout: &out, Stderr: &errOut}
	want := compact(t, `{"v":2,"set_up":false,"account":null,"checked_at":"`+checkedAt+`","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[],"retry":null,"recovery":null,"removing":null,"restore":[],"retired":[],"sign_ins":null,"sign_in":null,"console":null,"sign_outs":null,"routine_ca":null,"stop":null}`)
	if code := Dispatch(t.Context(), Commands(), env, []string{"status", "--json"}); code != ExitDone || out.String() != want || errOut.Len() != 0 {
		t.Errorf("status --json = %d, stdout %q, stderr %q, want 0, %q and no stderr", code, out.String(), errOut.String(), want)
	}
}

func TestASignInShowsItsDisplayInTheKeyOfItsKindAndAnUnknownKindInNone(t *testing.T) {
	for _, tc := range []struct{ name, kind, display, want string }{
		{"google shows an email", "google", "me@example.com", `{"email":"me@example.com","login":null,"passkey_label":null}`},
		{"github shows a login without its @", "github", "@octo", `{"email":null,"login":"octo","passkey_label":null}`},
		{"passkey shows a label", "passkey", "laptop", `{"email":null,"login":null,"passkey_label":"laptop"}`},
		{"an unknown kind shows none", "facebook", "me@example.com", `{"email":null,"login":null,"passkey_label":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(displayOf(tc.kind, tc.display))
			if err != nil || string(got) != tc.want {
				t.Errorf("displayOf(%q, %q) = %s (%v), want %s", tc.kind, tc.display, got, err, tc.want)
			}
		})
	}
}
