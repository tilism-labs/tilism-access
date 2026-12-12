package enrol

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/ownerssh"
)

const (
	caUninstallDeadline = 5 * time.Minute
	caInstalledDeadline = time.Minute
	// caNotInstalled is the exit status of tlmaccess-ca --installed for a host with no part of a CA (cahost.ExitNotInstalled).
	// It is an answer, because --installed gives every error 1.
	caNotInstalled = 3
	maxCAAnswer    = 4 << 10
)

// The refusals of [UninstallCA], besides the errors of [ownerssh.Run]. ErrCARefused is the parent of the 2 that tlmaccess-ca
// tells apart by its exit status, each of which removed nothing. An error that is none of them is a run that may have taken
// a CA half away.
var (
	ErrCARefused  = errors.New("enrol: the server refused to remove the CA")
	ErrCAPlatform = fmt.Errorf("%w: it is not Linux with systemd and tlmaccess-ca", ErrCARefused)
	// ErrCAUserTaken is an account that is called tlmaccess-ca and that tlmaccess did not make, which it never deletes.
	ErrCAUserTaken = fmt.Errorf("%w: it has an account called tlmaccess-ca that is not a service account", ErrCARefused)
)

// UninstallCA has the server of s run `sudo -n tlmaccess-ca --uninstall`, which removes the CA's unit, state, config and user.
// Only exit status 0 is nil, so that a removal that did not finish is never read as one that did. Running it again finishes a
// removal that stopped half way.
func UninstallCA(ctx context.Context, s *Session, server string) error {
	if _, err := s.Run(ctx, caUninstallCommand, nil, ownerssh.Limits{Deadline: caUninstallDeadline, MaxStdout: maxCAAnswer, MaxStderr: maxStderr}); err != nil {
		return caError(caUninstall, server, err)
	}
	return nil
}

// CAInstalled has the server of s run `sudo -n tlmaccess-ca --installed`, which changes nothing, and reports whether any part
// of a CA is on it: true for exit status 0 and false for [caNotInstalled]. Any other end is an error, so that only the host's
// answer of none is ever read as no CA.
func CAInstalled(ctx context.Context, s *Session, server string) (bool, error) {
	_, err := s.Run(ctx, caInstalledCommand, nil, ownerssh.Limits{Deadline: caInstalledDeadline, MaxStdout: maxCAAnswer, MaxStderr: maxStderr})
	var exit interface{ ExitCode() int }
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitCode() == caNotInstalled:
		return false, nil
	}
	return false, caError(caInstalled, server, err)
}

type caMode int

const (
	caUninstall caMode = iota
	caInstalled
)

// caError returns the refusal that the exit status of a failed [ownerssh.Run] names, with the advice for server and the run's
// own error after it, or the run's error for any other status.
func caError(mode caMode, server string, err error) error {
	var exit interface{ ExitCode() int }
	if !errors.As(err, &exit) {
		return fmt.Errorf("enrol: tlmaccess-ca did not answer: %w", err)
	}
	advice, refusal := caRefusal(mode, exit.ExitCode(), server)
	if refusal == nil {
		return fmt.Errorf("enrol: tlmaccess-ca did not finish: %w", err)
	}
	return fmt.Errorf("%w. %s. %w", refusal, advice, err)
}

// caRefusal is the 1 table of what the exit status of tlmaccess-ca means to the owner's tool: codes 4 and 5 are those of
// cmd/tlmaccess-ca/main.go, and 127 is the shell's for a host with no such file. --installed refuses nothing, because it answers 0
// or 3 and gives every error 1. A status that it does not know is a nil refusal.
func caRefusal(mode caMode, status int, server string) (advice string, refusal error) {
	switch {
	case mode == caInstalled:
		return "", nil
	case status == 4 || status == 127:
		return fmt.Sprintf("Nothing was removed on %[1]s, because a CA runs only on a server that has Linux with systemd and the host release that carries tlmaccess-ca, and Tilism Access can't remove one from any other. If your policy names %[1]s as your routine CA and you think its key was stolen, run tlmaccess ca host on another server now, because your servers trust the old key until a new CA is published", server), ErrCAPlatform
	case status == 5:
		return fmt.Sprintf("Nothing was removed on %[1]s, because Tilism Access never deletes an account that it did not make. Rename or remove that account on %[1]s, and run tlmaccess ca uninstall %[1]s again", server), ErrCAUserTaken
	}
	return "", nil
}
