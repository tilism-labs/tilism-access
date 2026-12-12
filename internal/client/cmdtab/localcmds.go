package cmdtab

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tilism-labs/tlmaccess/internal/client/local"
	"github.com/tilism-labs/tlmaccess/internal/hostanswer"
)

// rollbackWarning is what `tlmaccess local rollback` says before it asks. A rollback withdraws tlmaccess's whole drop-in, and the
// break-glass keys are in the key files that it names, so they go too.
const rollbackWarning = `This takes Tilism Access out of sshd on this server, and once your access rules have applied here, Tilism Access
can't enrol it again yet. sshd then reads only this server's own key files, as it did before enrolment:
owner certificates, routine and agent access, and the keys that Tilism Access rendered, break-glass among them, stop
working here. If none of your keys is in the accounts' own authorized_keys, you can no longer log in.
`

const (
	rollbackQuestion = "Roll this server back?"
	rolledBackLine   = "Tilism Access is out of sshd on this server, which serves its own sshd configuration now."
	statusSealed     = "This server holds a signed applied-state report. tlmaccess status NAME on an owner device reads it verified."
	statusNeedsRoot  = "The rest needs root, through sudo."
)

// noReportNote is the note of root's status for a server with no report. With [hostanswer.Dangers] it decides the
// status's exit.
const noReportNote = hostanswer.NotePrefix + "status: " + hostanswer.NoReport

var (
	errRollbackNoTerminal = errors.New("rolling back this server asks you to confirm it, which needs a terminal. Run tlmaccess local rollback in one, or give --yes to answer that question yourself")
	errRollbackDeclined   = errors.New("not confirmed, so nothing was changed")
	errRollbackPending    = errors.New("The rollback is pending, and every run of the host service tries sshd's reload again. Run tlmaccess local status to see when it lands.") //nolint:staticcheck // ST1005: the message is a whole sentence, which ends with a full stop
	errRollbackNeedsRoot  = errors.New("the rollback needs root, through sudo, and sudo did not run it")
	errNotInstalled       = errors.New("tlmaccess-apply is not installed on this server")
)

// localRunner is the machine's own runner, which asks sudo for a password only when stdin is a terminal.
func (c *Call) localRunner() local.Runner {
	return local.Runner{Terminal: c.adminFor().Terminal, Stdin: c.Stdin, Attended: local.Attended()}
}

// checkLocal refuses, before it asks or runs anything, a platform that is not Linux and a server without tlmaccess-apply.
func checkLocal(r local.Runner) error {
	if err := r.Check(); err != nil {
		return err
	}
	if err := r.Installed(); err != nil {
		return errNotInstalled
	}
	return nil
}

func localRollbackHandler(ctx context.Context, c *Call) error {
	return localRollback(ctx, c, c.localRunner())
}

func localStatusHandler(ctx context.Context, c *Call) error {
	return localStatus(ctx, c, c.localRunner())
}

// localRollback reports success only for exit 0 with an answer that decodes as rolled_back; everything else, a pending
// rollback included, is exit 1, and a note after a success is exit 3. tlmaccess writes nothing itself: the host's mark is the
// commit point, and running the command again finishes a rollback that a crash or a failed reload left.
func localRollback(ctx context.Context, c *Call, r local.Runner) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("local rollback takes no arguments. Run tlmaccess help local rollback for its form")}
	}
	if err := checkLocal(r); err != nil {
		return err
	}
	yes := c.Has("yes")
	if !yes && !r.Terminal {
		return errRollbackNoTerminal
	}
	say(c.Stderr, "%s", rollbackWarning)
	if !yes {
		switch ok, err := c.adminFor().Confirm(bufio.NewReader(c.Stdin), rollbackQuestion); {
		case err != nil:
			return err
		case !ok:
			return errRollbackDeclined
		}
	}
	res, err := r.Run(ctx, local.Rollback, true)
	if err != nil {
		return err
	}
	notes := res.Notes()
	answer, answerErr := hostanswer.DecodeRolledBack(res.Stdout)
	switch {
	case answerErr == nil && answer.RolledBack && res.Exit == 0:
		say(c.Stdout, "%s\n", rolledBackLine)
		if len(notes) == 0 {
			return nil
		}
		sayAll(c.Stderr, notes)
		return &ExitError{ExitLook, nil}
	case answerErr == nil && answer.Pending:
		sayAll(c.Stderr, notes)
		return errRollbackPending
	case res.RefusedBySudo():
		sayAll(c.Stderr, notes)
		return errRollbackNeedsRoot
	}
	sayAll(c.Stderr, notes)
	if answerErr != nil {
		return fmt.Errorf("tlmaccess-apply rollback exited %d, and its answer is not one that Tilism Access reads: %w", res.Exit, answerErr)
	}
	return fmt.Errorf("tlmaccess-apply rollback exited %d, so its answer is not taken as a rollback that landed", res.Exit)
}

// localStatus names the host's sealed report and does not show it, because a reader may parse it only once its signature
// verifies, which the server's tool cannot do. A danger note or no report is exit 3, a sudo refusal ends at the liveness line
// as exit 0, and any other failure of root's status is exit 1.
func localStatus(ctx context.Context, c *Call, r local.Runner) error {
	if len(c.Args) > 0 {
		return &ExitError{ExitUsage, errors.New("local status takes no arguments. Run tlmaccess help local status for its form")}
	}
	if err := checkLocal(r); err != nil {
		return err
	}
	if err := printLiveness(ctx, c, r); err != nil {
		return err
	}
	res, err := r.Run(ctx, local.Status, true)
	if err != nil {
		return err
	}
	if res.RefusedBySudo() {
		say(c.Stdout, "%s\n", statusNeedsRoot)
		return nil
	}
	notes := res.Notes()
	if res.Exit != 0 && !res.Says(noReportNote) {
		sayAll(c.Stderr, notes)
		return fmt.Errorf("tlmaccess-apply status exited %d", res.Exit)
	}
	sayAll(c.Stdout, notes)
	if res.Exit == 0 {
		say(c.Stdout, "%s\n", statusSealed)
	}
	if res.Exit != 0 || hostanswer.Dangers(res.Stderr) != nil {
		return &ExitError{ExitLook, nil}
	}
	return nil
}

// printLiveness runs the status verb without root and prints its answer. The version is printed as it is, since
// [hostanswer.DecodeLiveness] admits only printable ASCII with no space for it.
func printLiveness(ctx context.Context, c *Call, r local.Runner) error {
	res, err := r.Run(ctx, local.Status, false)
	if err != nil {
		return err
	}
	live, err := hostanswer.DecodeLiveness(res.Stdout)
	if res.Exit != 0 || err != nil {
		sayAll(c.Stderr, res.Notes())
		if res.Exit != 0 {
			err = fmt.Errorf("it exited %d", res.Exit)
		}
		return fmt.Errorf("tlmaccess-apply status gave no answer that Tilism Access reads: %w", err)
	}
	if live.Started == 0 {
		say(c.Stdout, "tlmaccess-apply %s, has not run yet\n", live.Version)
		return nil
	}
	phase := "finished"
	if live.Running {
		phase = "running"
	}
	say(c.Stdout, "tlmaccess-apply %s, last run started %s, %s\n", live.Version, time.Unix(live.Started, 0).UTC().Format(time.RFC3339), phase)
	return nil
}

func sayAll(w io.Writer, lines []string) {
	for _, line := range lines {
		say(w, "%s\n", line)
	}
}
