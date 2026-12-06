package publish

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestEveryStopOfTheAppsRecoveryPrintsItsIdAndEndsAtExit1(t *testing.T) {
	t.Parallel()
	mac, macRead := policydoc.AdminKey{Key: lineOf(p256Key(t)), Label: "mac", Kind: "se"}, lineOf(p256Key(t))
	head := policydoc.Doc{AdminKeys: policydoc.NewList(mac), ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: macRead, Device: "mac"})}
	macFingerprint, err := entryFingerprint(mac.Key)
	if err != nil {
		t.Fatal(err)
	}
	macReadFingerprint, err := entryFingerprint(macRead)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		err        error
		undeclared bool
		want       func(*recoverAppDoc)
	}{
		{name: "a head whose threshold is above 1", err: thresholdStop{errAppRecoverThreshold, 3},
			want: func(d *recoverAppDoc) { three, id := uint64(3), stopThreshold; d.Threshold, d.Stop = &three, &id }},
		{name: "a carry that the owner must drop", err: fmt.Errorf("%w: %w", errAppRecoverCarry, errors.New("could not judge")), want: stopsAt(stopCarry)},
		{name: "a carry past the file that keeps a change", err: errAppRecoverCarryTooLarge, want: stopsAt(stopCarry)},
		{name: "a description past the helper's floor", err: errAppRecoverCarryLinesTooLarge, want: stopsAt(stopCarry)},
		{name: "a --lost that the head's candidates no longer allow", err: staleChoice{errAppRecoverNotCandidate, head, []policydoc.AdminKey{mac}, ""},
			want: func(d *recoverAppDoc) {
				id := stopChoiceStale
				d.Stop, d.Candidates = &id, []recoverAppCandidate{{Label: "mac", Fingerprint: macFingerprint, Kind: "se", ReadFingerprint: macReadFingerprint}}
			}},
		{name: "a head that still holds a lost key after the drops", err: fmt.Errorf("%w. The coordination service answered the drops: %w", errAppRecoverLostHeld, errors.New("timeout")),
			want: stopsAt(stopLostHeld)},
		{name: "a head below a recorded publish", err: fmt.Errorf("%w. It serves version 6", errRecoverHeadBehind), want: stopsAt(stopHeadBehind)},
		{name: "a helper whose forget is the way on", err: fmt.Errorf("%w. The helper answers version 7", errRecoverHelperForget), want: stopsAt(stopForget)},
		{name: "a head that holds a lost device's read key alone", err: errAppRecoverLostReadAlone, want: stopsAt(stopLostReadKey)},
		{name: "a done recovery whose keys a kept device removed", err: errRecoveryDoneThenRemoved, want: stopsAt(stopNewKey)},
		{name: "a state that --fresh-state does not retire", err: errStateInUse, want: stopsAt(stopStateInUse)},
		{name: "a terminal's recovery whose keys may be in the account", err: fmt.Errorf("%w (a pair waits)", errTerminalPublished), want: stopsAt(stopTerminalPublished)},
		{name: "a recovery publish that got no verdict", err: fmt.Errorf("%w: %w", errAppRecoverNoVerdict, errors.New("timeout")), want: stopsAt(stopService)},
		{name: "a helper that can't take a recovery", err: fmt.Errorf("%w: %w", errAppRecoverNoRecoveryCall, errors.New("unknown command")), want: stopsAt(stopNoRecovery)},
		{name: "an owner who said no at the helper", err: fmt.Errorf("the helper: %w", signer.ErrDeclined), want: stopsAt(stopDeclined)},
		{name: "an error that no sentinel names", err: errAppRecoverNotBuilt, want: stopsAt(stopOther)},
		{name: "a run that stops before its helper declared its storage", err: errors.New("the helper failed"), undeclared: true, want: stopsAt(stopOther)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := keys.Key{Label: "mac-2", Pub: lineOf(p256Key(t)), Storage: signer.StorageSE}
			acct := keys.Account{Tenant: "123e4567-e89b-42d3-a456-426614174000", URL: "https://coordinator.example.com:8443", Pin: "sha256:" + fmt.Sprintf("%064x", 1)}
			var out, told bytes.Buffer
			p := Publisher{Admin: keys.Admin{Out: &out, Err: &told}}
			stopped := declared(app, tc.err)
			wantKey := app
			if tc.undeclared {
				stopped, wantKey.Storage = tc.err, ""
			}
			got := p.endApp(localstate.Paths{Owner: t.TempDir()}, keys.Key{Label: app.Label, Pub: app.Pub}, acct, stopped)
			want := appRecoverDocOf(wantKey, acct, keys.State{})
			tc.want(&want)
			var wantOut bytes.Buffer
			if err := writeRecoverAppDoc(&wantOut, want); err != nil {
				t.Fatal(err)
			}
			// The errors are compared by their text, because a stop that carries a list is no comparable target of errors.Is.
			if got == nil || got.Error() != tc.err.Error() || errors.Is(got, machine.ErrSetupWaiting) || out.String() != wantOut.String() || told.Len() != 0 {
				t.Errorf("the end = %v, stdout %q, stderr %q, want the error as exit 1 with stdout %q and nothing on stderr", got, &out, &told, &wantOut)
			}
		})
	}
}

func stopsAt(id string) func(*recoverAppDoc) { return func(d *recoverAppDoc) { d.Stop = &id } }

func TestTheEndsOfExit2AndExit75AndAWaitPrintNoDocument(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
	}{
		{"a flag that breaks its rule", machine.Usage("a flag breaks its rule")},
		{"the lock of another tilism command", localstate.ErrBusy},
		{"a wait that printed its document", machine.ErrSetupWaiting},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, told bytes.Buffer
			p := Publisher{Admin: keys.Admin{Out: &out, Err: &told}}
			if got := p.endApp(localstate.Paths{Owner: t.TempDir()}, keys.Key{}, keys.Account{}, tc.err); !errors.Is(got, tc.err) || out.Len() != 0 || told.Len() != 0 {
				t.Errorf("the end = %v, stdout %q, stderr %q, want the error as it is and nothing printed", got, &out, &told)
			}
		})
	}
}
