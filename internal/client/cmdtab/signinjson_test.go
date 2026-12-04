package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/signin"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const signinCode = "Q09ERUNPREVDT0RFQ09ERUNPREVDT0RFQ09ERUNPREU"

type fakeSigninForms struct {
	page  string
	end   error
	calls []string
}

func (f *fakeSigninForms) Start(_ context.Context, provider, client string) (string, error) {
	f.calls = append(f.calls, "Start "+provider+" "+client)
	if f.end != nil {
		return "", f.end
	}
	return f.page, nil
}

func (f *fakeSigninForms) Finish(_ context.Context, code string) error {
	f.calls = append(f.calls, "Finish "+code)
	return f.end
}

func (f *fakeSigninForms) RemoveMethod(_ context.Context, id string) error {
	f.calls = append(f.calls, "RemoveMethod "+id)
	return f.end
}

func (f *fakeSigninForms) Toggle(context.Context, bool) error {
	f.calls = append(f.calls, "Toggle")
	return f.end
}

type signinCall struct {
	inCall bool
	args   []string
	flags  map[string][]string
	stdin  string
}

func (sc signinCall) run(t *testing.T, command string, forms signinForms) (code int, stdout, line string) {
	t.Helper()
	ctx := t.Context()
	if sc.inCall {
		ctx = signer.WithCallbacks(ctx, func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	}
	var out bytes.Buffer
	flags := map[string][]string{"json": nil}
	for k, v := range sc.flags {
		flags[k] = v
	}
	c := &Call{Args: sc.args, Stdin: strings.NewReader(sc.stdin), Stdout: &out, flags: flags}
	var err error
	switch command {
	case "signin add":
		err = signinAddJSON(ctx, c, forms)
	case "signin remove":
		err = signinRemoveJSON(ctx, c, forms)
	default:
		err = signinProvidersJSON(ctx, c, forms, false)
	}
	return exitCode(err, false), out.String(), errText(err)
}

func privateCodeFile(t *testing.T, text string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSigninJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism signin add PROVIDER --begin --json`, `tilism signin add --finish --app-code-stdin --json`, `tilism signin remove --method-id ID --json` and `tilism signin providers off|on --json`")
	page, err := handoff.AppURL(handoff.Input{Console: "https://console.example.com", Purpose: handoff.PurposeAdd,
		Tenant: "123e4567-e89b-42d3-a456-426614174000", Run: "Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Z2FycGx",
		Challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, handoff.ClientMac)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		command string
		call    signinCall
		end     error
		exit    int
	}{
		{"a begin on the Mac", "signin add", signinCall{args: []string{"google"}, flags: map[string][]string{"begin": nil}}, nil, ExitDone},
		{"a finish in a call", "signin add", signinCall{inCall: true, flags: map[string][]string{"finish": nil,
			signinCodeFlags.File: {privateCodeFile(t, signinCode+"\n", 0o600)}}}, nil, ExitDone},
		{"a removal that the coordination service refused", "signin remove", signinCall{flags: map[string][]string{"method-id": {strings.Repeat("a", 32)}}}, signin.ErrMethod, ExitLook},
	}
	if len(examples) != len(tests) {
		t.Fatalf("the section holds %d json examples, want %d", len(examples), len(tests))
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			forms := &fakeSigninForms{page: page, end: tc.end}
			code, out, _ := tc.call.run(t, tc.command, forms)
			if code != tc.exit || out != examples[i] {
				t.Errorf("exit %d and\n%s\nwant exit %d and\n%s", code, out, tc.exit, examples[i])
			}
		})
	}
}

func TestTheSigninFormsHoldStep1BeforeTheyOpenAnything(t *testing.T) {
	finish := func(sc signinCall) signinCall {
		if sc.flags == nil {
			sc.flags = map[string][]string{}
		}
		sc.flags["finish"] = nil
		return sc
	}
	for _, tc := range []struct {
		name    string
		command string
		call    signinCall
	}{
		{"--app-code-stdin in a call", "signin add", finish(signinCall{inCall: true, flags: map[string][]string{signinCodeFlags.Stdin: nil}, stdin: signinCode + "\n"})},
		{"--app-code-file outside a call", "signin add", finish(signinCall{flags: map[string][]string{signinCodeFlags.File: {privateCodeFile(t, signinCode+"\n", 0o600)}}})},
		{"a line of stdin over 64 bytes", "signin add", finish(signinCall{flags: map[string][]string{signinCodeFlags.Stdin: nil}, stdin: strings.Repeat("A", 65) + "\n"})},
		{"a code file that others can read", "signin add", finish(signinCall{inCall: true, flags: map[string][]string{signinCodeFlags.File: {privateCodeFile(t, signinCode+"\n", 0o644)}}})},
		{"a code outside the challenge grammar", "signin add", finish(signinCall{flags: map[string][]string{signinCodeFlags.Stdin: nil}, stdin: strings.Repeat("A", 42) + "\n"})},
		{"a finish with no code", "signin add", finish(signinCall{})},
		{"both --begin and --finish", "signin add", finish(signinCall{args: []string{"google"}, flags: map[string][]string{"begin": nil}})},
		{"a begin of no provider of signin.md's", "signin add", signinCall{args: []string{"gitlab"}, flags: map[string][]string{"begin": nil}}},
		{"a method ID outside its grammar", "signin remove", signinCall{flags: map[string][]string{"method-id": {strings.Repeat("A", 32)}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forms := &fakeSigninForms{}
			code, out, line := tc.call.run(t, tc.command, forms)
			if code != ExitUsage || out != "" || len(forms.calls) != 0 {
				t.Errorf("exit %d with stdout %q and the runs %q, want exit %d, no stdout and no run", code, out, forms.calls, ExitUsage)
			}
			if strings.Contains(line, signinCode) || strings.Contains(line, strings.Repeat("A", 42)) {
				t.Errorf("the line %q holds the code", line)
			}
		})
	}
}

func TestAFormEndsAtADocumentOnlyForAStop(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  error
		exit int
		out  string
	}{
		{"a change whose answers were lost", signin.ErrUnknownOutcome, ExitLook, `{"v":1,"end":null,"stop":"unknown"}` + "\n"},
		{"a state that can't be read", errors.New("the owner state can't be read"), ExitFailed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, _ := signinCall{}.run(t, "signin providers", &fakeSigninForms{end: tc.end})
			if code != tc.exit || out != tc.out {
				t.Errorf("exit %d and %q, want exit %d and %q", code, out, tc.exit, tc.out)
			}
		})
	}
}

func TestACallRefusesTheSigninTerminalForms(t *testing.T) {
	for _, args := range [][]string{{"signin", "add", "google"}, {"signin", "remove"}, {"signin", "providers", "off"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, out, errOut := dispatchDevice(t, true, args)
			if code != ExitUsage || out != "" || !strings.Contains(errOut, "a call into the app runs only tilism "+strings.Join(args[:2], " ")) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d and the call's refusal", code, out, errOut, ExitUsage)
			}
		})
	}
}
