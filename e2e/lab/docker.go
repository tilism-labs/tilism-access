// Package lab drives Docker for the integration-sshd tests. Every command is a fixed argv passed to [exec.CommandContext], so no
// shell reads any of it, and what a killed run left carries a label that the next run's [Lab.Sweep] removes.
package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
)

type Result struct {
	Stdout, Stderr []byte
	Exit           int
}

// Combined is standard output and then standard error, for the caller that reads both as 1 text.
func (r Result) Combined() string { return string(r.Stdout) + string(r.Stderr) }

// docker runs `docker args` with stdin as its input. A nonzero exit is part of the result, because a container's command
// says "no" with its exit status. err is for a command that could not run at all, which includes Docker's own exits 125
// to 127.
func docker(ctx context.Context, stdin []byte, args ...string) (Result, error) {
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // G204: the arguments are this package's literals and values that its callers chose, each 1 argument
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.Exit = exit.ExitCode()
		if res.Exit >= 125 && res.Exit <= 127 {
			return res, fmt.Errorf("docker %s: exit %d: %s", verb, res.Exit, bytes.TrimSpace(res.Stderr))
		}
	default:
		return res, fmt.Errorf("docker %s: %w", verb, err)
	}
	return res, nil
}
