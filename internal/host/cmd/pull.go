//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

// PullTimes are pull's clock: Wait is how long it waits for a run that answers, StartAfter how long it gives sync's
// delivery to start one before it starts apply's unit itself, and Poll how often it reads status.json.
type PullTimes struct{ Wait, StartAfter, Poll time.Duration }

// DefaultPullTimes are 30 s in all, and 10 s for sync's round, which posts the report, fetches and renames what it got
// into the inbox, well within a held fetch's 25 s.
var DefaultPullTimes = PullTimes{Wait: 30 * time.Second, StartAfter: 10 * time.Second, Poll: 250 * time.Millisecond}

func unanswered(wait time.Duration) error {
	return fmt.Errorf("no answer from tlmaccess-syncd in %s; it may still be fetching; check with: tilism local status", wait)
}

type pulled struct {
	Answered bool   `bundle:"answered"`
	V        uint64 `bundle:"v"`
}

// applyUnit is apply's own unit, which pull starts when no run has answered (runner's pin permits only tilism's units).
var applyUnit = runner.Cmd{Name: "systemctl", Args: []string{"start", "--no-block", "tlmaccess-apply.service"}}

// pull asks sync for a round now by writing a fresh applied report under the state lock, and waits without the lock for a
// run that started after it to end. A rolled-back host gets no report, since one would reset the coordinator's stale-host
// alarm, the one sign that a rolled-back host gives. It exits 0 once a run answered, and 1 when none did in Wait.
func pull(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("pull", flag.ContinueOnError), args); err != nil {
		return err
	}
	facts, err := e.Facts()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Pull.Wait)
	defer cancel()
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	asked := e.Clock()
	var reported bool
	if err := h.locked(ctx, e.Pull.Poll, func() error {
		switch off, err := h.store.RolledBack(ctx); {
		case err != nil:
			return err
		case off:
			note(e, "this server is rolled back, so pull writes no applied report and waits for a run")
			return nil
		}
		key, err := loadReportKey(e.Paths.Etc)
		if err != nil {
			return err
		}
		err = h.report(ctx, key, asked)
		reported = err == nil
		if errors.Is(err, errNoReissue) {
			return nil
		}
		return err
	}); err != nil {
		return err
	}
	answered, err := h.wait(ctx, asked, facts.Systemd, !reported)
	if err != nil {
		return err
	}
	if err := answer(e, &pulled{Answered: answered, V: outputVersion}); err != nil || answered {
		return err
	}
	return unanswered(e.Pull.Wait)
}

func (h *host) wait(ctx context.Context, asked time.Time, systemd, startNow bool) (bool, error) {
	startAt := asked.Add(h.e.Pull.StartAfter)
	started := false
	for {
		st, err := spool.ReadStatus(h.e.Paths.Base)
		ran := err == nil && st.Started > asked.Unix()
		if ran && !st.Running {
			return true, nil
		}
		if systemd && !started && !ran && (startNow || !h.e.Clock().Before(startAt)) {
			if err := h.e.Run.Run(applyUnit); err != nil {
				note(h.e, "apply's unit did not start, so the answer waits for the timer's run: %v", err)
			}
			started = true
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(h.e.Pull.Poll):
		}
	}
}
