// Package sessions ends the SSH sessions that a key or a certificate opened once it has been revoked, or the certificate
// has expired, since sshd checks them only at login. What opened a connection comes from sshd's own journal line, never
// from the account's auth file, which is read only for a certificate's end.
package sessions

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Logins is what Enforce needs of report.Reader: the login that opened the connection whose privileged process is pid,
// which started at start. The bool is false when the journal proves none, and the error [report.ErrClaimsOnly] when the
// host's log is one that cannot.
type Logins interface {
	Accepted(ctx context.Context, pid int, start time.Time) (report.Acceptance, bool, error)
}

var _ Logins = report.Reader{}

// Killer is what Enforce needs of runner.Host. The signal goes to a pid that Kill checks is running the file that the
// name, sshd or sshd-session, resolves to, and Combined runs only the systemctl that kills a session's scope.
type Killer interface {
	Kill(name string, pid int, sig syscall.Signal) error
	Combined(runner.Cmd) ([]byte, error)
	RunsProgram(name string, pid int) bool
}

type Revoked interface {
	Keys() []ssh.PublicKey
	Serials() []bundle.CertSerial
	IDs() []bundle.CertID
}

var _ Revoked = bundle.Revoked{}

type Report struct {
	Ended   int
	Dangers []string
}

// maxDangers bounds the lines of one run that name a session, because an account can make any number of sessions with an
// auth file that holds nothing to judge.
const maxDangers = 20

// Enforce ends every session whose key or certificate is revoked by rev or whose certificate has expired at at, and an at of 0 expires none. A failure on one session
// never stops the others, and when ctx ends the sessions already judged to end are still ended. Judging starts at the connection that turn names, so a turn that varies
// reaches every connection despite a deadline.
func Enforce(ctx context.Context, procs platform.Processes, logins Logins, k Killer, rev Revoked, at, turn uint64) (Report, error) {
	list, err := procs.List(ctx)
	switch {
	case errors.Is(err, platform.ErrUnsupported):
		return Report{Dangers: []string{"this host cannot list its processes, so no session is ended when its certificate lapses"}}, nil
	case err != nil:
		return Report{}, fmt.Errorf("sessions: list processes: %w", err)
	}
	var rep Report
	if at == 0 {
		rep.Dangers = append(rep.Dangers, "the host knows no time, so no session is ended for an expired certificate")
	}
	j := judge{procs: procs, logins: logins, at: at, revoked: newRevocations(rev)}
	var errs []error
	var ending []connection
	conns := find(list, func(pid int) bool { return runsSshd(k, pid) })
	for i := range conns {
		if err := ctx.Err(); err != nil {
			errs = append(errs, fmt.Errorf("sessions: %d of %d connections are not judged: %w", len(conns)-i, len(conns), err))
			break
		}
		c := conns[(int(turn%uint64(len(conns)))+i)%len(conns)] //nolint:gosec // G115: the remainder is below len(conns)
		end, danger := j.verdict(ctx, c)
		if danger != "" {
			rep.Dangers = append(rep.Dangers, danger)
		}
		if end {
			ending = append(ending, c)
		}
	}
	// The sessions judged to end are ended even when the run was cancelled while judging the rest, since that narrows.
	ended, dangers, err := endConnections(context.WithoutCancel(ctx), procs, k, ending)
	if err != nil {
		errs = append(errs, err)
	}
	rep.Ended = ended
	rep.Dangers = append(rep.Dangers, dangers...)
	if len(rep.Dangers) > maxDangers {
		rep.Dangers = append(rep.Dangers[:maxDangers], fmt.Sprintf("and %d more lines like these", len(rep.Dangers)-maxDangers))
	}
	if j.unproven > 0 {
		rep.Dangers = append(rep.Dangers, fmt.Sprintf("%d sshd connections have no login line that the journal proves, so they are left alone", j.unproven))
	}
	return rep, errors.Join(errs...)
}
