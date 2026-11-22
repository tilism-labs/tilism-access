package scan

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/client/scan/scantest"
)

func testReader() Reader {
	return Reader{Environ: []string{"PATH=" + os.Getenv("PATH")}, Deadline: 30 * time.Second, MaxBytes: 1 << 20}
}

func TestSSHLineAndLoaderAreFixed(t *testing.T) {
	tests := []struct {
		name, settings string
		gssapi         []string
	}{
		{"an ssh that has GSSAPIKeyExchange", `printf 'user u\ngssapikeyexchange no\n'`, []string{"-o", "GSSAPIKeyExchange=no"}},
		{"an ssh that lacks it", `printf 'user u\n'`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scantest.FakeSSHAnswering(t, tt.settings, ":")
			for sudo, loader := range map[bool]string{false: `/bin/sh -c 'eval "$(/bin/cat)"'`, true: `sudo -n /bin/sh -c 'eval "$(/bin/cat)"'`} {
				want := append([]string{"ssh", "-a", "-x", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
					"-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8", "-o", "ControlMaster=no", "-o", "ControlPath=none",
					"-o", "VerifyHostKeyDNS=no"}, tt.gssapi...)
				want = append(want, "-o", "StrictHostKeyChecking=yes", "--", "web1", loader)
				if got := Command(t.Context(), testReader().Environ, "web1", sudo); !slices.Equal(got, want) {
					t.Errorf("Command(sudo %v) = %q, want %q", sudo, got, want)
				}
			}
		})
	}
}

func TestReadRefusesATargetThatIsNotAHostNameBeforeSSHRuns(t *testing.T) {
	saved := scantest.FakeSSH(t, "echo '=== end'")
	for _, target := range []string{"-oProxyCommand=x", "-v", "", "web 1", "web1;id", "a@b@c", "../web1", "web1\n", "-", "@web1", strings.Repeat("a", 256)} {
		if _, err := testReader().Read(t.Context(), target); !errors.Is(err, ErrBadTarget) {
			t.Errorf("Read(%q) = %v, want ErrBadTarget", target, err)
		}
	}
	if saved("argv") != "" {
		t.Errorf("ssh ran for a target that was refused: %q", saved("argv"))
	}
}

func TestReadRunsTheFixedSSHLineWithAnAllowlistedEnvironment(t *testing.T) {
	saved := scantest.FakeSSH(t, "echo '=== end'")
	r := testReader()
	r.Sudo = true
	r.Environ = append(r.Environ, "SSH_AUTH_SOCK=/run/agent", "LD_PRELOAD=/x.so", "EVIL=1", "SSH_ASKPASS=/x")
	out, err := r.Read(t.Context(), "deploy@web1.example.com")
	if err != nil || out != "=== end\n" {
		t.Fatalf("Read = %q, %v", out, err)
	}
	if got, want := strings.Split(strings.TrimSuffix(saved("argv"), "\n"), "\n"), Command(t.Context(), r.Environ, "deploy@web1.example.com", true)[1:]; !slices.Equal(got, want) {
		t.Errorf("ssh ran with %q, want %q", got, want)
	}
	if saved("stdin") != Script() {
		t.Error("ssh did not get the script on its standard input")
	}
	env := saved("env")
	for _, bad := range []string{"LD_PRELOAD=", "EVIL=", "SSH_ASKPASS=/x"} {
		if strings.Contains(env, bad) {
			t.Errorf("ssh got %s from the environment", bad)
		}
	}
	for _, want := range []string{"SSH_AUTH_SOCK=/run/agent", "SSH_ASKPASS_REQUIRE=never"} {
		if !strings.Contains(env, want) {
			t.Errorf("ssh did not get %s", want)
		}
	}
}

func TestReadQuotesWhatSSHSaysWhenItFails(t *testing.T) {
	scantest.FakeSSH(t, "printf 'denied\\033[31m by the host\\n' >&2; exit 255")
	_, err := testReader().Read(t.Context(), "web1")
	if err == nil || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), `denied\x1b[31m`) {
		t.Errorf("Read = %v, want the failure with the host's control character quoted", err)
	}
}

func TestReadRefusesOutputOverTheCapAndStopsSSH(t *testing.T) {
	saved := scantest.FakeSSH(t, "head -c 5000 /dev/zero | tr '\\0' x; sleep 2; echo done >\"$LOG/finished\"")
	r := testReader()
	r.MaxBytes = 100
	if _, err := r.Read(t.Context(), "web1"); !errors.Is(err, ownerssh.ErrTooLong) {
		t.Fatalf("Read = %v, want ownerssh.ErrTooLong", err)
	}
	if saved("finished") != "" {
		t.Error("ssh was left to run to its end")
	}
}

func TestReadGivesUpOnAHostThatNeverAnswers(t *testing.T) {
	scantest.FakeSSH(t, "exec sleep 60")
	r := testReader()
	r.Deadline = 300 * time.Millisecond
	if _, err := r.Read(context.Background(), "web1"); !errors.Is(err, ownerssh.ErrDeadline) {
		t.Fatalf("Read = %v, want ownerssh.ErrDeadline", err)
	}
}
