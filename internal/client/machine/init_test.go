package machine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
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

		{"--read-signer-cmd on the key step's form", append([]string{"owner", "--json", "--read-signer-cmd", "VAL-READ"}, appKeyFlags...), nil},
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

func TestTheAppsFormOfRecoverIsNotBuiltUntilItsSetupIsBound(t *testing.T) {
	r := newRig(t, false, "", nil)
	err := r.m.Init(t.Context(), appRecoverArgs(""))
	if err == nil || errors.Is(err, ErrUsage) || len(r.calls) != 0 {
		t.Errorf("Init = %v and the setups ran %v, want an error that is no usage error and none run", err, r.calls)
	}
}
