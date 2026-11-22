//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
)

var errNoReport = errors.New(hostanswer.NoReport)

// status prints, as root, outbox/applied.json as it is, and needs no state lock since a run replaces the file by rename.
// Without root it reads only status.json.
func status(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("status", flag.ContinueOnError), args); err != nil {
		return err
	}
	if !e.Root {
		st, err := spool.ReadStatus(e.Paths.Base)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return answer(e, &hostanswer.Liveness{Running: st.Running, Started: st.Started, V: outputVersion, Version: e.Version})
	}
	if err := noteRollBack(ctx, e); err != nil {
		return err
	}
	l, err := e.Layout()
	if err != nil {
		return err
	}
	sp, err := spool.Open(e.Paths.Base, l)
	if err != nil {
		return err
	}
	defer sp.Close()
	s, err := sp.LastApplied()
	if errors.Is(err, fs.ErrNotExist) {
		return errNoReport
	}
	if err != nil {
		return err
	}
	b, err := wire.EncodeSealed(s)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.Stdout, "%s\n", b)
	return err
}

// noteRollBack notes the rollback of a server that is rolled back, without the state lock and with no verifier, since
// the mark is 1 file that a run replaces by rename and it holds no signature.
func noteRollBack(ctx context.Context, e Env) error {
	st, err := state.Open(e.Paths.State(), e.Run, nil)
	if err != nil {
		return err
	}
	if off, err := st.RolledBack(ctx); err != nil || !off {
		return err
	}
	pending, err := st.RollBackPending(ctx)
	if err != nil {
		return err
	}
	foreign, err := st.RollBackForeign(ctx)
	switch {
	case err != nil:
		return err
	case pending && foreign != "":
		noteDanger(e, "this server's rollback is pending, since its drop-in path %q holds a file that tilism did not write, "+
			"which sshd may serve; once it is removed, run tlmaccess-apply rollback again", foreign)
	case pending:
		noteDanger(e, "this server's rollback is pending: sshd may still serve tilism's drop-in, since its reload has not landed, and each run tries it again")
	default:
		noteDanger(e, "this server is rolled back, so it writes no applied report, and the one below is the last from before the rollback")
	}
	return nil
}
