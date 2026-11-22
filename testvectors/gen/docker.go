package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

type runner interface {
	run(ctx context.Context, service, work string, stdin []byte, args ...string) (result, error)
}

// compose runs the containers of compose.yaml. Every command is `docker compose -f … -p tlmaccess-testvectors …`, so
// the generator never touches another project's containers.
type compose struct {
	file    string
	project string
}

type result struct {
	stdout, stderr []byte
	exit           int
}

// run starts service with args, work mounted at /work and stdin as its input, and returns what it printed. A nonzero
// exit is part of the result and not an error, because ssh-keygen -Y verify says "no" with its exit status. err is for
// a command that could not be run at all, which includes Docker's own failures (exit 125 to 127).
func (c compose) run(ctx context.Context, service, work string, stdin []byte, args ...string) (result, error) {
	all := append([]string{"compose", "-f", c.file, "-p", c.project, "run", "--rm", "--no-deps", "-T", service}, args...)
	cmd := exec.CommandContext(ctx, "docker", all...) //nolint:gosec // G204: the arguments are this program's own literals, and service is a name from compose.yaml
	cmd.Env = append(os.Environ(), "TV_WORK="+work, "HOST_UID="+strconv.Itoa(os.Getuid()), "HOST_GID="+strconv.Itoa(os.Getgid()))
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := result{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.exit = exit.ExitCode()
		if res.exit >= 125 && res.exit <= 127 {
			return res, fmt.Errorf("docker compose run %s: exit %d: %s", service, res.exit, bytes.TrimSpace(res.stderr))
		}
	default:
		return res, fmt.Errorf("docker compose run %s: %w", service, err)
	}
	return res, nil
}

// build builds every image that compose.yaml defines, which is a cache hit when no Dockerfile changed, so that a run
// never uses an image older than its Dockerfile.
func (c compose) build(ctx context.Context, scratch string) error {
	cmd := exec.CommandContext(ctx, "docker", "compose", "-f", c.file, "-p", c.project, "build", "--quiet") //nolint:gosec // G204: literals
	cmd.Env = append(os.Environ(), "TV_WORK="+scratch, "HOST_UID="+strconv.Itoa(os.Getuid()), "HOST_GID="+strconv.Itoa(os.Getgid()))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker compose build: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}
