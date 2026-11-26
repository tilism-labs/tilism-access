package cmdtab

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/notify"
)

func TestNotificationsRegisterRefusesAFlagThatIsNotInItsSpellingAndNeverShowsTheToken(t *testing.T) {
	const good = "0a1b2c3d"
	tests := []struct {
		name  string
		args  []string
		token string
		code  int
		says  string
	}{
		{"a token and an environment of their spellings", []string{"--apns-token", good, "--environment", "production"}, good, ExitFailed, "this machine has no admin keys"},
		{"development", []string{"--apns-token", good, "--environment", "development"}, good, ExitFailed, "this machine has no admin keys"},
		{"no token", []string{"--environment", "production"}, "", ExitUsage, "apns_token is 0 bytes"},
		{"an empty token", []string{"--apns-token", "", "--environment", "production"}, "", ExitUsage, "apns_token is 0 bytes"},
		{"an odd number of digits", []string{"--apns-token", "0a1b2", "--environment", "production"}, "0a1b2", ExitUsage, "--apns-token takes"},
		{"upper case", []string{"--apns-token", "0A1B2C", "--environment", "production"}, "0A1B2C", ExitUsage, "--apns-token takes"},
		{"a byte that is not a digit", []string{"--apns-token", "0a1bzz", "--environment", "production"}, "0a1bzz", ExitUsage, "--apns-token takes"},
		{"257 bytes", []string{"--apns-token", strings.Repeat("ab", 257), "--environment", "production"}, strings.Repeat("ab", 257), ExitUsage, "apns_token is 257 bytes"},
		{"no environment", []string{"--apns-token", good}, good, ExitUsage, "--environment takes"},
		{"an environment in upper case", []string{"--apns-token", good, "--environment", "Production"}, good, ExitUsage, "--environment takes"},
		{"an environment that is neither", []string{"--apns-token", good, "--environment", "sandbox"}, good, ExitUsage, "--environment takes"},
		{"an empty environment", []string{"--apns-token", good, "--environment", ""}, good, ExitUsage, "--environment takes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			args := append([]string{"notifications", "register"}, tc.args...)
			if code := Dispatch(t.Context(), Commands(), env, args); code != tc.code || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%d args = %d, stderr %q, want %d and %q", len(args), code, errOut.String(), tc.code, tc.says)
			}
			if tc.token != "" && (strings.Contains(out.String(), tc.token) || strings.Contains(errOut.String(), tc.token)) {
				t.Errorf("a stream holds the token: stdout %q, stderr %q", out.String(), errOut.String())
			}
		})
	}
}

func TestNotifyExitTellsAnAnswerThatChangedNothingFromAFailure(t *testing.T) {
	refusal := &notify.Refusal{}
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"a refusal of the service", refusal, ExitLook},
		{"any other error", errors.New("the coordination service did not take the notifications call"), ExitFailed},
		{"no error", nil, ExitDone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := notifyExit(tc.err)
			if got := exitCode(err, false); got != tc.code || errText(err) != errText(tc.err) {
				t.Errorf("exit code = %d with the text %q, want %d and %q", got, errText(err), tc.code, errText(tc.err))
			}
		})
	}
}
