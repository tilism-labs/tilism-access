package cmdtab

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/push"
	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/packaging"
)

func TestHostCommandsRefuseAWrongCommandLineBeforeTouchingAnyState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no name", []string{"host", "add"}, "host add takes 1 server name"},
		{"2 names", []string{"host", "add", "a", "b"}, "host add takes 1 server name"},
		{"a name that is no host name", []string{"host", "add", "Web 1"}, "is not a host name"},
		{"a target that ssh would read as an option", []string{"host", "add", "web1", "--target", "-oProxyCommand=x"}, "not user@host with a host name or an address"},
		{"a fingerprint in another spelling", []string{"host", "add", "web1", "--fingerprint", "MD5:aa"}, "SHA256"},
		{"--yes, which no flag of host add answers", []string{"host", "add", "web1", "--yes"}, "unknown flag"},
		{"setup-root with no name", []string{"host", "setup-root"}, "host setup-root takes 1 server name"},
		{"setup-root with 2 names", []string{"host", "setup-root", "a", "b"}, "host setup-root takes 1 server name"},
		{"setup-root with a name that is no host name", []string{"host", "setup-root", "*"}, "is not a host name"},
		{"push with a name that is no server name", []string{"host", "push", "web1", "--", "-oProxyCommand=x"}, "is not a server name in lower case"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader("y\n"), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}

func TestHostAddRefusesAReleaseDirectoryUntilTheBinaryPinsAReleaseKey(t *testing.T) {
	if _, err := release.Keys(packaging.ReleasePub()); err == nil {
		t.Skip("this build pins a release key")
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(func(string) string { return "" }), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"host", "add", "web1", "--target", "deploy@web1", "--release", t.TempDir()})
	if code != ExitFailed || !strings.Contains(errOut.String(), release.ErrNoReleaseKey.Error()) || out.Len() != 0 {
		t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitFailed, release.ErrNoReleaseKey)
	}
}

func TestOwnerEditExitCodes(t *testing.T) {
	waits := fmt.Errorf("web1 is not set up yet, and policy.yaml keeps the grant: %w", publish.ErrChangeWaits)
	usage := &publish.UsageError{Err: errors.New("x is not a host name in lower case")}
	look := &publish.LookError{Text: "web1 is rolled back already, and the publish that follows met another tilism command's lock"}
	tests := []struct {
		name string
		err  error
		want int
		text string
	}{
		{"a run that did everything", nil, ExitDone, ""},
		{"a change that waits for more admin keys", waits, ExitWaiting, waits.Error()},
		{"a name that is no host name", usage, ExitUsage, usage.Error()},
		{"a refusal of the file", errors.New("policy.yaml names no host web1"), ExitFailed, "policy.yaml names no host web1"},
		{"a busy lock that host remove met after the rollback, which is a look and not 75", look, ExitLook, look.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ownerEditExit(tc.err)
			if got := exitCode(err, false); got != tc.want || errText(err) != tc.text {
				t.Errorf("exit code = %d with the text %q, want %d and %q", got, errText(err), tc.want, tc.text)
			}
		})
	}
}

func TestHostPushExitCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
		text string
	}{
		{"a run with nothing to look at", nil, ExitDone, ""},
		{"a server that is sent and not confirmed", fmt.Errorf("%w", push.ErrNeedsLook), ExitLook, ""},
		{"a name that is no server name", fmt.Errorf("%w: %s", push.ErrUsage, "x"), ExitUsage, "push: the command line is wrong: x"},
		{"a lock that is busy", fmt.Errorf("the owner state: %w", localstate.ErrBusy), ExitBusy, "the owner state: " + localstate.ErrBusy.Error()},
		{"a stored head that can't be read", errors.New("nothing was sent"), ExitFailed, "nothing was sent"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := hostPushExit(tc.err)
			if got := exitCode(err, false); got != tc.want || errText(err) != tc.text {
				t.Errorf("exit code = %d with the text %q, want %d and %q", got, errText(err), tc.want, tc.text)
			}
		})
	}
}

func TestHostAddAdviceParsesBackToTheSameRun(t *testing.T) {
	tests := []publish.HostAdd{
		{Name: "web1", Target: "deploy@web1.example", Fingerprint: "SHA256:aBIOfKW9sVI83/yVRFL9rur46yXWfHqTF80ahHdglOA", Release: "/srv/release", Service: "https://coordinator.lan.test:8443"},
		{Name: "web1"},
		{Name: "web1", Target: "deploy@web1.example"},
	}
	for _, want := range tests {
		t.Run(want.Command(), func(t *testing.T) {
			words := strings.Fields(want.Command())
			if len(words) < 1 || words[0] != "tilism" {
				t.Fatalf("the advice %q does not start with tilism", want.Command())
			}
			p, err := Commands().parse(words[1:])
			if err != nil {
				t.Fatalf("the command refuses its own advice: %v", err)
			}
			if got := hostAddOf(&p.call); got.Name != want.Name || got.Target != want.Target || got.Fingerprint != want.Fingerprint || got.Release != want.Release || got.Service != want.Service {
				t.Errorf("the advice %q reads back as the target %q, fingerprint %q, release %q and service %q, want the run it came from", want.Command(), got.Target, got.Fingerprint, got.Release, got.Service)
			}
		})
	}
}

func TestHostAddExitCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"a run that did everything", nil, ExitDone},
		{"a command line that was refused", &publish.UsageError{Err: errors.New("no")}, ExitUsage},
		{"a look after the enrol", &publish.LookError{Text: "host web1 is enrolled and has not reported"}, ExitLook},
		{"a look that tells of a lock", &publish.LookError{Text: fmt.Sprintf("host web1 is enrolled: %v", localstate.ErrBusy)}, ExitLook},
		{"a lock met before the host was touched", fmt.Errorf("host add: %w", localstate.ErrBusy), ExitBusy},
		{"a locked read key met before the host was touched", fmt.Errorf("host add: %w", keys.ErrReadKeyLocked), ExitLocked},
		{"a refusal that is neither a usage error nor a look", publish.ErrNotBuiltYet, ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCode(hostAddExit(tc.err), false); got != tc.want {
				t.Errorf("exit code = %d, want %d", got, tc.want)
			}
		})
	}
}
