package machine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

const recoverAppCall Mode = "recover-app"

var dropsHash = "sha256:" + strings.Repeat("ab", 32)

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
		{"with a token", appRecoverArgs("", "--token-file", "VAL-TOKEN"), nil},
		{"with another mode", appRecoverArgs("", "agent"), nil},

		{"--lost on the key step's form", append([]string{"owner", "--json", lost, "mac"}, appKeyFlags...), nil},
		{"--lost on the account token's form", append([]string{"owner", "--token-file", "VAL-TOKEN", lost, "mac"}, confirmFlags...), nil},
		{"--confirm-drops on no recovery", []string{"owner", "--confirm-drops", dropsHash}, nil},
		{"--lost on the terminal's form", append([]string{lost, "mac"}, recoverArgs...), nil},
		{"--confirm-drops on the terminal's form", append([]string{"--confirm-drops", dropsHash}, recoverArgs...), nil},

		{"--confirm-drops in upper case", appRecoverArgs("", "--confirm-drops", "sha256:"+strings.Repeat("AB", 32)), nil},
		{"--confirm-drops twice", appRecoverArgs("", "--confirm-drops", dropsHash, "--confirm-drops", dropsHash), nil},
		{"--lost twice", appRecoverArgs("", lost, "mac", lost, "mac"), nil},
		{"--lost that is no label", appRecoverArgs("", lost, "VAL-LOST"), nil},
		{"--lost needs a value", appRecoverArgs("", lost), nil},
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
			if got := in.RecoverApp; got == nil || !slices.Equal(got.Lost, tc.call.Lost) || got.ConfirmDrops != tc.call.ConfirmDrops {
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

func TestTheAppsFormOfRecoverIsNotBuiltUntilItsSetupIsBound(t *testing.T) {
	r := newRig(t, false, "", nil)
	err := r.m.Init(t.Context(), appRecoverArgs(""))
	if err == nil || errors.Is(err, ErrUsage) || len(r.calls) != 0 {
		t.Errorf("Init = %v and the setups ran %v, want an error that is no usage error and none run", err, r.calls)
	}
}
