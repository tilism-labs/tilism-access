package cmdtab

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestTheLoginAgentCommandRunsOnAMachineOfEitherMode(t *testing.T) {
	for name, modes := range map[string]Set{"an owner": Owner, "an agent": Agent, "no mode": 0} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := Dispatch(t.Context(), Commands(), Env{Modes: modes, Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: &stderr}, []string{"login-agent"})
			if code != ExitUsage || !strings.Contains(stderr.String(), "login-agent takes only --socket PATH") {
				t.Errorf("login-agent exited %d saying %q, want its own usage refusal with exit %d", code, stderr.String(), ExitUsage)
			}
		})
	}
}
