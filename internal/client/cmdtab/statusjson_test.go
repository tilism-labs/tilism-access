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

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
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

func head13(servers ...publish.ServerLine) publish.Status {
	return publish.Status{
		At: clockAt, Head: &publish.Head{Version: 13, Hash: headHash, Admins: []publish.Admin{{Label: "mac", Fingerprint: macPrint}, {Label: "phone", Fingerprint: phonePrint}}},
		Servers: servers,
	}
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

	tests := []struct {
		name   string
		status publish.Status
		want   string
	}{
		{"a server that is current", head13(web1Current()), `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"web1","tags":["web"],"host_key":"` + web1Print + `","pin":"host-cert","state":"current","expected_version":13,` +
			`"report":{"reported_at":"` + reportedAt + `","applied_version":13},"looks":[],"info":[]}],"kept_change":null,"waiting_for":[]}`},
		{"a report that did not verify is no report", head13(unverifiable), `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"db1","tags":[],"host_key":"` + db1Print + `","pin":"first-use","state":"unverifiable","expected_version":13,"report":null,"looks":[],"info":[]}],"kept_change":null,"waiting_for":[]}`},
		{"a server that is stale still prints the document, with its older report", head13(stale), `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"web1","tags":["web"],"host_key":"` + web1Print + `","pin":"host-cert","state":"stale","expected_version":13,` +
			`"report":{"reported_at":"` + staleAt + `","applied_version":12},"looks":[],"info":[]}],"kept_change":null,"waiting_for":[]}`},
		{"a HOST that was asked for and is not in the head is dropped", head13(unlisted), `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],"servers":[],"kept_change":null,"waiting_for":[]}`},
		{"a server that this device holds no pin for says none, and no key", head13(unrecorded), `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":{"version":13,"hash":"` + headHash + `"},` +
			`"devices":[{"label":"mac","fingerprint":"` + macPrint + `"},{"label":"phone","fingerprint":"` + phonePrint + `"}],` +
			`"servers":[{"name":"db1","tags":[],"host_key":"","pin":"none","state":"unconfirmed","expected_version":13,` +
			`"report":{"reported_at":"` + reportedAt + `","applied_version":13},"looks":[],"info":[]}],"kept_change":null,"waiting_for":[]}`},
		{"an account that published no policy", publish.Status{At: clockAt, Info: []string{"No policy is published yet, so there is no server to show."}},
			`{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[]}`},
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
	notSetUp := `{"v":1,"set_up":false,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[]}`
	lapsedDoc := `{"v":1,"set_up":true,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":["republish"]}`
	lapsed := head13(web1Current())
	lapsed.Expired = "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."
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
	noPolicy := func(k *publish.KeptChange) publish.Status { return publish.Status{At: clockAt, Kept: k} }
	lapsed := noPolicy(kept(changes.RefusedFinal))
	lapsed.Expired = "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish."
	document := func(setUp, kept, waiting string) string {
		return `{"v":1,"set_up":` + setUp + `,"checked_at":"` + checkedAt + `","policy":null,"devices":[],"servers":[],"kept_change":` + kept + `,"waiting_for":` + waiting + `}`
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
		{"a pair that no refusal has reached", noPolicy(kept(changes.NotRefused)), ExitDone, document("true", pair("null"), "[]")},
		{"a pair that was refused for good", noPolicy(kept(changes.RefusedFinal)), ExitDone, document("true", pair(`"final"`), "[]")},
		{"a pair that was refused and is sent again", noPolicy(kept(changes.RefusedRetrying)), ExitDone, document("true", pair(`"retrying"`), "[]")},
		{"a pair at a head that lapsed", lapsed, ExitLook, document("true", pair(`"final"`), `["republish"]`)},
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

func TestStatusJSONIsOfferedByTheCommandTable(t *testing.T) {
	var out, errOut bytes.Buffer
	c := statusCall(t, nil, &out, &errOut)
	c.Admin.Now = func() time.Time { return clockAt }
	env := Env{Machine: c.Machine, Admin: c.Admin, Stdout: &out, Stderr: &errOut}
	want := compact(t, `{"v":1,"set_up":false,"checked_at":"`+checkedAt+`","policy":null,"devices":[],"servers":[],"kept_change":null,"waiting_for":[]}`)
	if code := Dispatch(t.Context(), Commands(), env, []string{"status", "--json"}); code != ExitDone || out.String() != want || errOut.Len() != 0 {
		t.Errorf("status --json = %d, stdout %q, stderr %q, want 0, %q and no stderr", code, out.String(), errOut.String(), want)
	}
}
