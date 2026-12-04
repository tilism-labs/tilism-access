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

const signinJoinCall Mode = "signin-join"

func signinJoinBegin(inCall bool, extra ...string) []string {
	args := []string{"--join-signin", "--begin", "--label", "desktop", "--confirm-url", "VAL-URL", "--confirm-pin", "VAL-PIN", "--console", "VAL-CONSOLE", "--json"}
	if !inCall {
		args = append(args, "--signer-cmd", "VAL-SIGNER", "--read-signer-cmd", "VAL-READ", "--pub", "VAL-PUB")
	}
	return append(args, extra...)
}

func signinJoinFinish(extra ...string) []string {
	return append([]string{"--join-signin", "--finish", "--json"}, extra...)
}

func TestTheSigninJoinFormsReachTheirSetupAndRefuseEveryOtherFlag(t *testing.T) {
	begin := SetupInput{JSON: true, SigninJoin: &SigninJoinFlags{Begin: true, Console: "VAL-CONSOLE"}, Confirmed: ConfirmedAccount{URL: "VAL-URL", Pin: "VAL-PIN"},
		Owner: OwnerKey{Label: "desktop", SignerCmd: "VAL-SIGNER", ReadSignerCmd: "VAL-READ", Pub: "VAL-PUB"}}
	beginInCall := begin
	beginInCall.Owner = OwnerKey{Label: "desktop", App: true}
	redeem := SetupInput{JSON: true, SigninJoin: &SigninJoinFlags{Finish: true, AppCodeFile: "/VAL-CODE"}, Owner: OwnerKey{App: true}}
	yes := SetupInput{JSON: true, SigninJoin: &SigninJoinFlags{Finish: true}, Confirmed: ConfirmedAccount{Tenant: "VAL-TENANT"}}
	scanned := SetupInput{JSON: true, SigninJoin: &SigninJoinFlags{Finish: true, ScanFile: "/VAL-SCAN"}, Owner: OwnerKey{App: true}}
	tests := []struct {
		name   string
		inCall bool
		args   []string
		want   *SetupInput
	}{
		{"the begin outside a call", false, signinJoinBegin(false), &begin},
		{"the begin in a call", true, signinJoinBegin(true), &beginInCall},
		{"the finish's redeem in a call", true, signinJoinFinish("--app-code-file", "/VAL-CODE"), &redeem},
		{"the finish's yes", false, signinJoinFinish("--confirm-tenant", "VAL-TENANT"), &yes},
		{"no --begin and no --finish", false, slices.DeleteFunc(signinJoinBegin(false), func(w string) bool { return w == "--begin" }), nil},
		{"no --json", false, slices.DeleteFunc(signinJoinBegin(false), func(w string) bool { return w == "--json" }), nil},
		{"a recovery flag", false, signinJoinBegin(false, "--recovery-pub", "VAL-RPUB"), nil},
		{"a label that is no account name", false, slices.Replace(signinJoinBegin(false), 3, 4, "Desk Top"), nil},
		{"no console", false, slices.Delete(signinJoinBegin(false), 8, 10), nil},
		{"the key flags in a call", true, signinJoinBegin(true, "--pub", "VAL-PUB"), nil},
		{"the sign-up form's service", false, signinJoinBegin(false, "--service", "VAL-SERVICE"), nil},
		{"a code flag on the begin", false, signinJoinBegin(false, "--app-code-stdin"), nil},
		{"a code and the yes in 1 call", false, signinJoinFinish("--app-code-stdin", "--confirm-tenant", "VAL-TENANT"), nil},
		{"the code flag of the other setting", true, signinJoinFinish("--app-code-stdin"), nil},
		{"a later finish with a scan in a call", true, signinJoinFinish("--scan-file", "/VAL-SCAN"), &scanned},
		{"an Approve for the confirmation", false, signinJoinFinish("--approve"), nil},
		{"a typed confirmation and a scan in 1 run", false, signinJoinFinish("--code-stdin", "--scan-stdin"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, false, "", nil)
			r.m.SigninJoin = func(_ context.Context, in SetupInput) error {
				r.calls, r.inputs = append(r.calls, signinJoinCall), append(r.inputs, in)
				return nil
			}
			ctx := t.Context()
			if tc.inCall {
				ctx = signer.WithCallbacks(ctx, nil, nil)
			}
			err := r.m.Init(ctx, tc.args)
			if tc.want == nil {
				if !errors.Is(err, ErrUsage) || len(r.calls) != 0 || strings.Contains(fmt.Sprint(err), "VAL-") {
					t.Fatalf("Init = %v and the setups ran %v, want a usage error that repeats no value and none run", err, r.calls)
				}
				return
			}
			if err != nil || !slices.Equal(r.calls, []Mode{signinJoinCall}) {
				t.Fatalf("Init = %v, the setups ran %v, want only the sign-in join's", err, r.calls)
			}
			in := r.inputs[0]
			if *in.SigninJoin != *tc.want.SigninJoin || in.JSON != tc.want.JSON || in.Owner != tc.want.Owner || in.Confirmed != tc.want.Confirmed {
				t.Errorf("the setup was given %+v, %+v and %+v, want %+v, %+v and %+v", *in.SigninJoin, in.Owner, in.Confirmed,
					*tc.want.SigninJoin, tc.want.Owner, tc.want.Confirmed)
			}
		})
	}
}
