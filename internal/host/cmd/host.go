//go:build unix

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/netdenial"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// host is the state directory and the spool of 1 verb. started is the start of the run that marked status.json running,
// in Unix seconds, and 0 before one has.
type host struct {
	e         Env
	store     *state.Store
	spool     *spool.Spool
	v         sigdoc.Verifier
	done      func()
	started   int64
	deadman   *time.Timer
	denial    report.Denial
	denialErr error
}

var errNoExit = errors.New("the environment has no Exit, so a run could not end itself at its hard bound")

// openHost opens the state directory and the spool, each held to the owner and mode that install gave it, and starts the
// timer that ends the process at the hard bound. Every verb that opens the state goes through it, so none can outlive it.
func openHost(ctx context.Context, e Env) (_ *host, err error) {
	if e.Exit == nil {
		return nil, errNoExit
	}
	deadman := time.AfterFunc(cmp.Or(e.HardBound, hardBound), func() { exitAtHardBound(e) })
	defer func() {
		if err != nil {
			deadman.Stop()
		}
	}()
	l, err := e.Layout()
	if err != nil {
		return nil, err
	}
	sp, err := spool.Open(e.Paths.Base, l)
	if err != nil {
		return nil, err
	}
	v, done, err := e.Verifier(ctx)
	if err != nil {
		sp.Close()
		return nil, err
	}
	store, err := state.Open(e.Paths.State(), e.Run, v)
	if err != nil {
		sp.Close()
		done()
		return nil, err
	}
	denial, denialErr := probeDenial(e)
	return &host{e: e, store: store, spool: sp, v: v, done: done, deadman: deadman, denial: denial, denialErr: denialErr}, nil
}

// probeDenial asks the kernel whether it denies this process the network. Only a refusal of the address family is
// denial, and a host whose init cannot be told gets the louder tier, so that no failure of that check hides a fault.
func probeDenial(e Env) (report.Denial, error) {
	found, err := e.Probe()
	switch found {
	case netdenial.Denied:
		return report.DenialInForce, nil
	case netdenial.Open:
		if !systemdOrUnknown(e) {
			return report.DenialResidual, nil
		}
		noteDanger(e, "kernel network denial is not in force for tlmaccess-apply, so only its code guards keep it off the network")
		return report.DenialOff, nil
	case netdenial.Unknown:
	}
	noteDanger(e, "tlmaccess-apply could not tell whether kernel network denial is in force, so only its code guards keep it off the network: %v", err)
	return report.DenialUnknown, err
}

// systemdOrUnknown is whether systemd runs, and true when that cannot be told, so that a failed check takes the louder tier.
func systemdOrUnknown(e Env) bool {
	systemd, err := e.Systemd()
	return systemd || err != nil
}

// exitAtHardBound ends the process, as a kill would: nothing a run holds is released, and the state is left for the next
// run's prologue to finish.
func exitAtHardBound(e Env) {
	noteDanger(e, "the run is past its hard bound and ends itself; the next run finishes what it left")
	e.Exit(exitHardBound)
}

func (h *host) close() {
	h.deadman.Stop()
	h.spool.Close()
	h.done()
}

var errNoReissue = errors.New("no applied report describes the applied document, so the next run writes one")

// report writes a fresh applied report for a one-shot, with a fresh nonce, the next ts and sync's key as it is now, and
// the caller holds the state lock. A host that has applied nothing gets one made whole from state/, a host whose newest
// report names the applied document gets that report again, and any other host gets errNoReissue.
func (h *host) report(ctx context.Context, key ssh.Signer, now time.Time) error {
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return err
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil {
		return err
	}
	fetcher, err := h.spool.FetcherKey()
	if err != nil {
		return err
	}
	last, had, err := h.last()
	if err != nil {
		return err
	}
	if applied {
		if !had || last.Host != en.Server || last.Hash != doc.Hash() {
			return errNoReissue
		}
		return h.publish(ctx, key, func(pub report.Publisher) error { return pub.Reissue(last, fetcher, now) })
	}
	mark, err := report.AdvanceMark(ctx, h.store, now, bundle.Grants{})
	if err != nil {
		return err
	}
	return h.fresh(ctx, key, apply.Report{}, mark, now)
}

// fresh writes the applied report that state/ and rep describe at the time mark mark. The caller holds the state lock.
func (h *host) fresh(ctx context.Context, key ssh.Signer, rep apply.Report, mark uint64, now time.Time) error {
	en, err := h.store.Enrolment(ctx)
	if err != nil {
		return err
	}
	doc, applied, err := h.store.Applied(ctx)
	if err != nil {
		return err
	}
	fetcher, err := h.spool.FetcherKey()
	if err != nil {
		return err
	}
	in := report.Applied{Host: en.Server, Build: h.e.Build, Mark: mark, FetcherKey: fetcher, Rejected: rep.Rejected,
		Dangers: rep.Dangers, InboxLeft: rep.Pulled.Inbox.Left, InboxUnread: rep.Pulled.Inbox.Unread,
		Denial: h.denial, DenialErr: h.denialErr}
	var g bundle.Grants
	// A record that arrives before a document applies is Deferred and never kept, so a host that has applied none has a
	// digest of none.
	var recs iter.Seq2[bundle.Stored, error]
	if applied {
		var ok bool
		if g, ok = doc.Grants(); !ok {
			return fmt.Errorf("the applied document is %v, not a grants document", doc.Kind())
		}
		in.Hash, in.Version, recs = doc.Hash(), g.Version, h.store.Records(ctx)
	}
	if in.Records, err = bundle.DigestOf(g, recs, time.Unix(int64(mark), 0)); err != nil { //nolint:gosec // G115: the mark is at most 2^53-1
		return err
	}
	last, had, err := h.last()
	if err != nil {
		return err
	}
	if in.RolledBack = report.RolledBack(last, had, in.Hash, in.Version); in.RolledBack {
		if in.Kept, err = h.kept(ctx, in.Version); err != nil {
			return err
		}
	}
	// The record copies that a push left pending are released only once a report that covers them is sealed, since a copy
	// that went out before the report of the document that admitted its signer would be refused for good.
	return h.publish(ctx, key, func(pub report.Publisher) error {
		if err := pub.Applied(in, now); err != nil {
			return err
		}
		return h.spool.ReleaseRecords()
	})
}

// kept is the rejection that every report names while the host is rolled back, or nil when none was kept or the applied
// version has reached the kept one's.
func (h *host) kept(ctx context.Context, applied uint64) (*report.Rejected, error) {
	hash, version, ok, err := h.store.KeptRejected(ctx)
	if err != nil || !ok || version <= applied {
		return nil, err
	}
	return report.KeptRejection(hash, version), nil
}

func (h *host) publish(ctx context.Context, key ssh.Signer, write func(report.Publisher) error) error {
	unlock, err := h.spool.LockReports(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return write(report.Publisher{Out: h.spool, Seal: seal(key)})
}

// last is the newest applied report in the outbox, and false when there is none. A report that does not decode is none,
// since apply only reads it to compare and to reissue.
func (h *host) last() (hostreport.AppliedReport, bool, error) {
	s, err := h.spool.LastApplied()
	if errors.Is(err, fs.ErrNotExist) {
		return hostreport.AppliedReport{}, false, nil
	}
	if err != nil {
		note(h.e, "the last applied report is not read, and the next one replaces it: %v", err)
		return hostreport.AppliedReport{}, false, nil
	}
	r, err := report.Last(s)
	if err != nil {
		note(h.e, "the last applied report is not read, and the next one replaces it: %v", err)
		return hostreport.AppliedReport{}, false, nil
	}
	return r, true, nil
}

// locked runs fn under the state lock, which it takes as soon as no run holds it, until ctx is done.
func (h *host) locked(ctx context.Context, poll time.Duration, fn func() error) error {
	for {
		unlock, err := h.store.Lock(ctx)
		if err == nil {
			return errors.Join(fn(), unlock())
		}
		if !errors.Is(err, state.ErrLocked) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", err, context.Cause(ctx))
		case <-time.After(poll):
		}
	}
}
