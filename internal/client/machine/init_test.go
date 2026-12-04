package machine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

const recoverAppCall Mode = "recover-app"

var dropsHash = "sha256:" + strings.Repeat("ab", 32)

var methodA, methodB = strings.Repeat("a1", 16), strings.Repeat("b2", 16)

var appRecoverFlags = [][]string{
	{"--recover"}, {"--key", "VAL-KEY"}, {"--signer-cmd", "VAL-SIGNER"}, {"--read-signer-cmd", "VAL-READ"}, {"--label", "VAL-LABEL"},
	{"--pub", "VAL-PUB"}, {"--confirm-tenant", "VAL-TENANT"}, {"--confirm-url", "VAL-URL"}, {"--confirm-pin", "VAL-PIN"}, {"--json"},
}

func appRecoverArgs(without string, extra ...string) []string {
	var args []string
	for _, flag := range appRecoverFlags {
		if flag[0] != without {
			args = append(args, flag...)
		}
	}
	return append(args, extra...)
}

func TestTheAppsFormOfRecover(t *testing.T) {
	const lost = "--lost"
	tests := []struct {
		name string
		args []string
		call *RecoverAppFlags
	}{
		{"the form runs its setup", appRecoverArgs(""), &RecoverAppFlags{}},
		{"--lost repeats and --confirm-drops takes a hash", appRecoverArgs("", lost, "mac", lost, "phone", "--confirm-drops", dropsHash),
			&RecoverAppFlags{Lost: []string{"mac", "phone"}, ConfirmDrops: dropsHash}},
		{"--drop-carry answers the drops", appRecoverArgs("", "--drop-carry"), &RecoverAppFlags{DropCarry: true}},
		{"--fresh-state recovers into a new state directory", appRecoverArgs("", "--fresh-state"), &RecoverAppFlags{FreshState: true}},
		{"--drop-method repeats and --confirm-methods takes a hash", appRecoverArgs("", "--drop-method", methodA, "--drop-method", methodB, "--confirm-methods", dropsHash),
			&RecoverAppFlags{DropMethods: []string{methodA, methodB}, ConfirmMethods: dropsHash}},
		{"--keep-methods keeps every sign-in method", appRecoverArgs("", "--keep-methods"), &RecoverAppFlags{KeepMethods: true}},

		{"without --recover the flags are no recovery", appRecoverArgs("--recover"), nil},
		{"without --key", appRecoverArgs("--key"), nil},
		{"without --signer-cmd", appRecoverArgs("--signer-cmd"), nil},
		{"without --read-signer-cmd", appRecoverArgs("--read-signer-cmd"), nil},
		{"without --label", appRecoverArgs("--label"), nil},
		{"without --pub", appRecoverArgs("--pub"), nil},
		{"without --confirm-tenant", appRecoverArgs("--confirm-tenant"), nil},
		{"without --confirm-url", appRecoverArgs("--confirm-url"), nil},
		{"without --confirm-pin", appRecoverArgs("--confirm-pin"), nil},
		{"without --json", appRecoverArgs("--json"), nil},
		{"with --recovery-pub", appRecoverArgs("", "--recovery-pub", "VAL-RPUB"), nil},
		{"with --replace-recovery-keys", appRecoverArgs("", "--replace-recovery-keys"), nil},
		{"with a token", appRecoverArgs("", "--token-file", "VAL-TOKEN"), nil},
		{"with another mode", appRecoverArgs("", "agent"), nil},

		{"--lost on the key step's form", append([]string{"owner", "--json", lost, "mac"}, appKeyFlags...), nil},
		{"--lost on the account token's form", append([]string{"owner", "--token-file", "VAL-TOKEN", lost, "mac"}, confirmFlags...), nil},
		{"--confirm-drops on no recovery", []string{"owner", "--confirm-drops", dropsHash}, nil},
		{"--lost on the terminal's form", append([]string{lost, "mac"}, recoverArgs...), nil},
		{"--confirm-drops on the terminal's form", append([]string{"--confirm-drops", dropsHash}, recoverArgs...), nil},
		{"--fresh-state on the terminal's form", append([]string{"--fresh-state"}, recoverArgs...), nil},

		{"--confirm-drops in upper case", appRecoverArgs("", "--confirm-drops", "sha256:"+strings.Repeat("AB", 32)), nil},
		{"--confirm-drops twice", appRecoverArgs("", "--confirm-drops", dropsHash, "--confirm-drops", dropsHash), nil},
		{"--drop-carry with --confirm-drops", appRecoverArgs("", "--drop-carry", "--confirm-drops", dropsHash), nil},
		{"--lost twice", appRecoverArgs("", lost, "mac", lost, "mac"), nil},
		{"--lost that is no label", appRecoverArgs("", lost, "VAL-LOST"), nil},
		{"--lost needs a value", appRecoverArgs("", lost), nil},
		{"--drop-method that is no method's id", appRecoverArgs("", "--drop-method", "VAL-METHOD"), nil},
		{"--drop-method twice", appRecoverArgs("", "--drop-method", methodA, "--drop-method", methodA), nil},
		{"--keep-methods with --drop-method", appRecoverArgs("", "--keep-methods", "--drop-method", methodA), nil},
		{"--confirm-methods without --drop-method", appRecoverArgs("", "--confirm-methods", dropsHash), nil},
		{"--confirm-methods that is no hash", appRecoverArgs("", "--drop-method", methodA, "--confirm-methods", "VAL-HASH"), nil},
		{"--confirm-methods twice", appRecoverArgs("", "--drop-method", methodA, "--confirm-methods", dropsHash, "--confirm-methods", dropsHash), nil},
		{"--drop-method on the terminal's form", append([]string{"--drop-method", methodA}, recoverArgs...), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, false, "", nil)
			r.m.RecoverApp = func(_ context.Context, in SetupInput) error {
				r.calls = append(r.calls, recoverAppCall)
				r.inputs = append(r.inputs, in)
				return nil
			}
			err := r.m.Init(t.Context(), tc.args)
			if tc.call == nil {
				if !errors.Is(err, ErrUsage) || len(r.calls) != 0 {
					t.Fatalf("Init = %v and the setups ran %v, want a usage error and none run", err, r.calls)
				}
				for _, word := range tc.args {
					// The words under 4 letters are those that a sentence holds by chance, such as the labels of appKeyFlags.
					if _, isMode := ParseMode(word); len(word) > 3 && !strings.HasPrefix(word, "--") && !isMode && strings.Contains(err.Error(), word) {
						t.Errorf("the refusal %q repeats the value %q", err, word)
					}
				}
				return
			}
			if err != nil || !slices.Equal(r.calls, []Mode{recoverAppCall}) {
				t.Fatalf("Init = %v and the setups ran %v, want only the app's recovery", err, r.calls)
			}
			in := r.inputs[0]
			wantKey := OwnerKey{SignerCmd: "VAL-SIGNER", ReadSignerCmd: "VAL-READ", Label: "VAL-LABEL", Pub: "VAL-PUB"}
			if !in.Recover || !in.JSON || in.RecoverKey != "VAL-KEY" || in.Owner != wantKey ||
				in.Confirmed != (ConfirmedAccount{Tenant: "VAL-TENANT", URL: "VAL-URL", Pin: "VAL-PIN"}) || in.Token != nil {
				t.Errorf("the setup was given %+v, want the flags of the form and no token", in)
			}
			if got := in.RecoverApp; got == nil || !slices.Equal(got.Lost, tc.call.Lost) || got.ConfirmDrops != tc.call.ConfirmDrops || got.DropCarry != tc.call.DropCarry || got.FreshState != tc.call.FreshState ||
				!slices.Equal(got.DropMethods, tc.call.DropMethods) || got.KeepMethods != tc.call.KeepMethods || got.ConfirmMethods != tc.call.ConfirmMethods {
				t.Errorf("the setup was given %+v, want %+v", got, tc.call)
			}
		})
	}
}

var (
	deviceFormFlags = [][]string{
		{"--device-token-file", "VAL-FILE"}, {"--confirm-tenant", "VAL-TENANT"}, {"--confirm-url", "VAL-URL"}, {"--confirm-pin", "VAL-PIN"}, {"--json"},
	}
	deviceKeyFlags = [][]string{{"--signer-cmd", "VAL-SIGNER"}, {"--read-signer-cmd", "VAL-READ"}, {"--pub", "VAL-PUB"}}
)

func deviceArgs(inCall bool, without string, extra ...string) []string {
	flags := deviceFormFlags
	if !inCall {
		flags = append(slices.Clone(deviceFormFlags), deviceKeyFlags...)
	}
	var args []string
	for _, flag := range flags {
		if flag[0] != without {
			args = append(args, flag...)
		}
	}
	return append(args, extra...)
}

func deviceRig(t *testing.T, inCall bool, stored Stored) (*rig, context.Context) {
	t.Helper()
	r := newRig(t, false, "", stored)
	r.m.DeviceJoin = func(_ context.Context, in SetupInput) error {
		r.calls = append(r.calls, deviceJoinCall)
		r.inputs = append(r.inputs, in)
		return nil
	}
	ctx := t.Context()
	if inCall {
		ctx = signer.WithCallbacks(ctx, nil, nil)
	}
	return r, ctx
}

const deviceJoinCall Mode = "device-join"

func TestTheDeviceTokenFormRefusesEveryFlagOutsideIt(t *testing.T) {
	tests := []struct {
		name         string
		without      string
		extra        []string
		terminalOnly bool
	}{
		{"a mode word", "", []string{"owner"}, false},
		{"--token-file", "", []string{"--token-file", "VAL-TOKEN"}, false},
		{"--token", "", []string{"--token"}, false},
		{"--recover", "", []string{"--recover"}, false},
		{"--key", "", []string{"--key", "VAL-KEY"}, false},
		{"--label", "", []string{"--label", "VAL-LABEL"}, false},
		{"--recovery-pub", "", []string{"--recovery-pub", "VAL-RPUB"}, false},
		{"--lost", "", []string{"--lost", "mac"}, false},
		{"--confirm-drops", "", []string{"--confirm-drops", dropsHash}, false},
		{"no --json", "--json", nil, false},
		{"2 of the 3 confirm flags", "--confirm-pin", nil, false},
		{"--wait-s with no file", "--device-token-file", []string{"--wait-s", "30"}, false},
		{"--device-token-file twice", "", []string{"--device-token-file", "VAL-FILE"}, false},
		{"--wait-s twice", "", []string{"--wait-s", "30", "--wait-s", "30"}, false},
		{"--scan-stdin with no file", "--device-token-file", []string{"--scan-stdin"}, false},
		{"a relative --scan-file", "", []string{"--scan-file", "VAL-SCAN"}, false},
		{"--signer-cmd and --read-signer-cmd with no --pub", "--pub", nil, true},
	}
	for _, tc := range tests {
		for _, inCall := range []bool{false, true} {
			if tc.terminalOnly && inCall {
				continue
			}
			t.Run(fmt.Sprintf("%s, call %t", tc.name, inCall), func(t *testing.T) {
				r, ctx := deviceRig(t, inCall, nil)
				err := r.m.Init(ctx, deviceArgs(inCall, tc.without, tc.extra...))
				if !errors.Is(err, ErrUsage) || len(r.calls) != 0 {
					t.Fatalf("Init = %v and the setups ran %v, want a usage error and none run", err, r.calls)
				}
				if strings.Contains(err.Error(), "VAL-") {
					t.Errorf("the refusal repeats a value: %v", err)
				}
			})
		}
	}
}

func TestTheDeviceTokenFormReachesItsSetupWithItsFlags(t *testing.T) {
	for _, inCall := range []bool{false, true} {
		t.Run(fmt.Sprintf("call %t", inCall), func(t *testing.T) {
			r, ctx := deviceRig(t, inCall, nil)
			if err := r.m.Init(ctx, deviceArgs(inCall, "")); err != nil || !slices.Equal(r.calls, []Mode{deviceJoinCall}) {
				t.Fatalf("Init = %v and the setups ran %v, want only the device's", err, r.calls)
			}
			in := r.inputs[0]
			wantKey := OwnerKey{SignerCmd: "VAL-SIGNER", ReadSignerCmd: "VAL-READ", Pub: "VAL-PUB"}
			if inCall {
				wantKey = OwnerKey{App: true}
			}
			if in.Owner != wantKey || !in.JSON || in.Token != nil || in.Confirmed != (ConfirmedAccount{Tenant: "VAL-TENANT", URL: "VAL-URL", Pin: "VAL-PIN"}) ||
				in.DeviceJoin == nil || *in.DeviceJoin != (DeviceJoinFlags{File: "VAL-FILE", WaitS: DefaultWaitS}) {
				t.Errorf("the setup was given %+v and %+v, want the flags of the form, no token and --wait-s %d", in, in.DeviceJoin, DefaultWaitS)
			}
		})
	}
}

func TestTheScanFlagsFollowTheRunsSetting(t *testing.T) {
	tests := []struct {
		name   string
		inCall bool
		extra  []string
		want   *DeviceJoinFlags
	}{
		{"--scan-stdin outside a call", false, []string{"--scan-stdin"}, &DeviceJoinFlags{File: "VAL-FILE", WaitS: DefaultWaitS, ScanStdin: true}},
		{"--scan-file in a call", true, []string{"--scan-file", "/scan"}, &DeviceJoinFlags{File: "VAL-FILE", WaitS: DefaultWaitS, ScanFile: "/scan"}},
		{"--scan-stdin in a call", true, []string{"--scan-stdin"}, nil},
		{"--scan-file outside a call", false, []string{"--scan-file", "/scan"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, ctx := deviceRig(t, tc.inCall, nil)
			err := r.m.Init(ctx, deviceArgs(tc.inCall, "", tc.extra...))
			switch {
			case tc.want == nil && (!errors.Is(err, ErrUsage) || len(r.calls) != 0):
				t.Errorf("Init = %v and the setups ran %v, want a usage error and none run", err, r.calls)
			case tc.want != nil && (err != nil || len(r.inputs) != 1 || *r.inputs[0].DeviceJoin != *tc.want):
				t.Errorf("Init = %v and the setups were given %+v, want %+v", err, r.inputs, tc.want)
			}
		})
	}
}

func TestWaitSIsAnIntegerFrom1To270(t *testing.T) {
	tests := []struct {
		value string
		want  int
	}{
		{"1", 1}, {"270", 270}, {"0", 0}, {"271", 0}, {"-1", 0}, {"1.5", 0}, {"60s", 0},
	}
	for _, tc := range tests {
		t.Run(tc.value, func(t *testing.T) {
			r, ctx := deviceRig(t, false, nil)
			err := r.m.Init(ctx, deviceArgs(false, "", "--wait-s", tc.value))
			switch {
			case tc.want == 0 && (!errors.Is(err, ErrUsage) || len(r.calls) != 0):
				t.Errorf("Init = %v and the setups ran %v, want a usage error and none run", err, r.calls)
			case tc.want != 0 && (err != nil || len(r.inputs) != 1 || r.inputs[0].DeviceJoin.WaitS != tc.want):
				t.Errorf("Init = %v and the setups were given %+v, want --wait-s %d", err, r.inputs, tc.want)
			}
		})
	}
}

func TestACallRefusesTheKeyFlagsOfTheDeviceForm(t *testing.T) {
	for _, flag := range deviceKeyFlags {
		t.Run(flag[0], func(t *testing.T) {
			r, ctx := deviceRig(t, true, nil)
			if err := r.m.Init(ctx, deviceArgs(true, "", flag...)); !errors.Is(err, errCallForm) || len(r.calls) != 0 {
				t.Errorf("Init = %v and the setups ran %v, want errCallForm and none run", err, r.calls)
			}
		})
	}
}

func TestTheDeviceTokenFormIsNotBuiltUntilItsSetupIsBound(t *testing.T) {
	r := newRig(t, false, "", nil)
	err := r.m.Init(t.Context(), deviceArgs(false, ""))
	if err == nil || errors.Is(err, ErrUsage) || len(r.calls) != 0 {
		t.Errorf("Init = %v and the setups ran %v, want an error that is no usage error and none run", err, r.calls)
	}
}

func TestADoneOwnerReachesTheDeviceFormsSetup(t *testing.T) {
	r, ctx := deviceRig(t, false, Stored{Owner: Done})
	if err := r.m.Init(ctx, deviceArgs(false, "")); err != nil || !slices.Equal(r.calls, []Mode{deviceJoinCall}) || r.out.Len() != 0 {
		t.Errorf("Init = %v, the setups ran %v and the output was %q, want only the device's setup", err, r.calls, r.out.String())
	}
}

const (
	deviceTokenText  = "a device token"
	agentTokenText   = "an agent's token"
	accountTokenText = "an account token"
)

func terminalJoinRig(t *testing.T, input, text string, stored Stored) (r *rig, file string) {
	t.Helper()
	r, _ = deviceRig(t, false, stored)
	r.m.In = strings.NewReader(input)
	r.m.IsAgentToken = func(text string) bool { return text == agentTokenText }
	r.m.IsDeviceToken = func(text string) bool { return text == deviceTokenText }
	file = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return r, file
}

func TestInitWithADeviceTokenRoutesToTheDeviceJoin(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		stored  Stored
		want    []Mode
		wantErr string
	}{
		{"a device token", deviceTokenText, nil, []Mode{deviceJoinCall}, ""},
		{"a device token on a done owner", deviceTokenText, Stored{Owner: Done}, []Mode{deviceJoinCall}, ""},
		{"an agent's token", agentTokenText, nil, []Mode{Agent}, ""},
		{"an account token", accountTokenText, nil, nil, "init can't tell which mode this token is for"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, file := terminalJoinRig(t, "", tc.token, tc.stored)
			err := r.m.Init(t.Context(), []string{"--token-file", file})
			if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) || !slices.Equal(r.calls, tc.want) {
				t.Fatalf("Init = %v and the setups ran %v, want %q and %v", err, r.calls, tc.wantErr, tc.want)
			}
			if tc.token != deviceTokenText {
				return
			}
			in := r.inputs[0]
			got, err := in.Token()
			if err != nil || got != deviceTokenText || in.DeviceJoin == nil || !in.DeviceJoin.Terminal() || in.DeviceJoin.WaitS != TerminalWaitS ||
				in.Confirmed.Given() || in.JSON {
				t.Errorf("the device join was given the token %q (%v) and %+v, want the token as classified, no FILE, no confirmed account and no --json", got, err, in)
			}
		})
	}
}

func TestADeviceTokenOnStdinIsRefused(t *testing.T) {
	r, _ := terminalJoinRig(t, deviceTokenText+"\n", deviceTokenText, nil)
	err := r.m.Init(t.Context(), []string{"--token-file", "-"})
	if err == nil || !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "can't come from stdin") || len(r.calls) != 0 {
		t.Fatalf("Init = %v and the setups ran %v, want a usage error that the token can't come from stdin and no setup", err, r.calls)
	}
	if stored, err := r.m.Stored(); err != nil || len(stored) != 0 {
		t.Errorf("the stored modes are %v (%v) after a refusal, want none", stored, err)
	}
}

func TestTheHelperOfADeviceJoinIsTakenOnlyWithADeviceToken(t *testing.T) {
	helper := []string{"--signer-cmd", "S", "--pub", "F"}
	fromFile := func(file string) []string { return []string{"--token-file", file} }
	tests := []struct {
		name   string
		token  string
		source func(file string) []string
		extra  []string
		want   OwnerKey
		prompt bool
	}{
		{"a device token in FILE with its helper", deviceTokenText, fromFile, helper, OwnerKey{SignerCmd: "S", Pub: "F"}, false},
		{"a typed token with its helper", deviceTokenText, func(string) []string { return []string{"--token"} }, helper, OwnerKey{SignerCmd: "S", Pub: "F"}, true},
		{"a FILE that is missing", deviceTokenText, func(file string) []string { return fromFile(file + ".missing") }, helper, OwnerKey{}, false},
		{"an agent's token in FILE with a helper", agentTokenText, fromFile, helper, OwnerKey{}, false},
		{"a helper with no --pub", deviceTokenText, fromFile, helper[:2], OwnerKey{}, false},
		{"a helper with a read key's helper", deviceTokenText, fromFile, append(slices.Clone(helper), "--read-signer-cmd", "R"), OwnerKey{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, file := terminalJoinRig(t, "", tc.token, nil)
			err := r.m.Init(t.Context(), append(tc.source(file), tc.extra...))
			if tc.want == (OwnerKey{}) {
				if !errors.Is(err, ErrUsage) || len(r.calls) != 0 {
					t.Errorf("Init = %v and the setups ran %v, want a usage error and no setup", err, r.calls)
				}
				return
			}
			if err != nil || !slices.Equal(r.calls, []Mode{deviceJoinCall}) || r.inputs[0].Owner != tc.want || r.inputs[0].TokenPrompt != tc.prompt {
				t.Errorf("Init = %v and the setups %v were given %+v, want the device join alone with the helper %+v and TokenPrompt %t", err, r.calls, r.inputs, tc.want, tc.prompt)
			}
		})
	}
}

func TestTheAppsFormOfRecoverIsNotBuiltUntilItsSetupIsBound(t *testing.T) {
	r := newRig(t, false, "", nil)
	err := r.m.Init(t.Context(), appRecoverArgs(""))
	if err == nil || errors.Is(err, ErrUsage) || len(r.calls) != 0 {
		t.Errorf("Init = %v and the setups ran %v, want an error that is no usage error and none run", err, r.calls)
	}
}
