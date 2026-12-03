//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"

	"github.com/tilism-labs/tilism-access/internal/host/delegateconf"
	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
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
	if err := noteDelegateConfig(ctx, e); err != nil {
		note(e, "could not tell whether delegate.json is usable: %v", err)
	}
	if err := noteForked(ctx, e); err != nil {
		note(e, "could not tell whether this server's policy follower is forked: %v", err)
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

// noteDelegateConfig says, on standard error, when this server cannot sign for the delegate that the applied grants document
// names, because delegate.json is missing or cannot be used. A failure to tell is the caller's to report, and never stops
// status.
func noteDelegateConfig(ctx context.Context, e Env) error {
	held, err := heldDelegateKeys(ctx, e)
	if err != nil || len(held) == 0 {
		return err
	}
	v, done, err := e.Verifier(ctx)
	if err != nil {
		return err
	}
	defer done()
	st, err := state.Open(e.Paths.State(), e.Run, v)
	if err != nil {
		return err
	}
	doc, applied, err := st.Applied(ctx)
	if err != nil || !applied {
		return err
	}
	g, ok := doc.Grants()
	if !ok {
		return nil
	}
	if named, err := delegatekey.NamedOf(held, g); err != nil || len(named) == 0 {
		return err
	}
	_, loadErr := delegateconf.Load(e.Paths.Etc)
	if loadErr == nil {
		return nil
	}
	en, err := st.Enrolment(ctx)
	if err != nil {
		return err
	}
	if errors.Is(loadErr, fs.ErrNotExist) {
		note(e, "%s is missing on %s, so %s signs no agent certificates. Run tilism host add %s to write it.", delegateconf.Name, en.Server, en.Server, en.Server)
	} else {
		note(e, "%s on %s cannot be used (%v), so %s signs no agent certificates.", delegateconf.Name, en.Server, loadErr, en.Server)
	}
	return nil
}

// noteForked says, on standard error, when the coordinator serves another document as the policy version that this server's
// follower holds, since the server then signs no agent certificates. A failure to tell is the caller's to report, and never
// stops status.
func noteForked(ctx context.Context, e Env) error {
	st, err := state.Open(e.Paths.State(), e.Run, nil)
	if err != nil {
		return err
	}
	m, ok, err := st.PolicyMarker(ctx)
	if err != nil || !ok || !m.Forked {
		return err
	}
	en, err := st.Enrolment(ctx)
	if err != nil {
		return err
	}
	note(e, "the coordinator serves another document as the policy version that %s follows, so %s signs no agent certificates until it serves the same document again.", en.Server, en.Server)
	return nil
}

// heldDelegateKeys is the public keys of the delegate keys that this server holds, as authorized_keys lines. It opens a
// store with no verifier, since delegate-keys.json holds no signature.
func heldDelegateKeys(ctx context.Context, e Env) ([]string, error) {
	st, err := state.Open(e.Paths.State(), e.Run, nil)
	if err != nil {
		return nil, err
	}
	set, _, err := st.DelegateKeys(ctx)
	if err != nil {
		return nil, err
	}
	return set.Pubs(), nil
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
		noteDanger(e, "this server's rollback is pending, since its drop-in path %q holds a file that Tilism Access did not write, "+
			"which sshd may serve; once it is removed, run tlmaccess-apply rollback again", foreign)
	case pending:
		noteDanger(e, "this server's rollback is pending: sshd may still serve Tilism Access's drop-in, since its reload has not landed, and each run tries it again")
	default:
		noteDanger(e, "this server is rolled back, so it writes no applied report, and the one below is the last from before the rollback")
		return noteAccessLeft(ctx, e, st)
	}
	return nil
}

// noteAccessLeft notes, on a server whose rollback is done, that no run has taken back the accounts' sudoers drop-ins yet,
// so that status never reads as a rollback that left no access while tlmaccess-root may still have its sudo.
func noteAccessLeft(ctx context.Context, e Env, st *state.Store) error {
	taken, err := st.RollBackAccessTaken(ctx)
	if err != nil || taken {
		return err
	}
	noteDanger(e, "this server's sudoers drop-ins of Tilism Access's accounts may still be in place, and each run tries to take them back")
	return nil
}
