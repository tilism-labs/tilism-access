//go:build unix

package report

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

var loginStateLimits = canon.Limits{MaxBytes: 512, MaxDepth: 2, MaxKey: 16, MaxString: 256, MaxEntries: 6, MaxValues: 9, MaxHeld: 4 << 10}

// EncodeLoginState is st as the bytes of state/logins.json. It refuses a state that [DecodeLoginState] would refuse, so
// that the host never writes a file it cannot read.
func EncodeLoginState(st LoginState) ([]byte, error) {
	b, err := canon.Encode(&st)
	if err == nil {
		_, err = DecodeLoginState(b)
	}
	if err != nil {
		return nil, fmt.Errorf("report: login state: %w", err)
	}
	return b, nil
}

func DecodeLoginState(b []byte) (LoginState, error) {
	var st LoginState
	if _, err := canon.Decode(b, loginStateLimits, &st); err != nil {
		return LoginState{}, err
	}
	return st, nil
}

type LoginStore interface {
	// LoginState is the kept state, and false for a host that has none. A file that does not decode is an error and
	// never none, so that a damaged file starts no fresh cursor and no numbering from 1.
	LoginState(ctx context.Context) (LoginState, bool, error)
	// SetLoginState keeps st durably before it returns.
	SetLoginState(ctx context.Context, st LoginState) error
}

type LastReports interface {
	LastSeq(dir string) (uint64, error)
	Report(dir string, seq uint64) (wire.Sealed, error)
	LastApplied() (wire.Sealed, error)
}

// LoginStep reads the login log from the kept cursor in batches, writes each batch's report to the outbox with
// [Publisher.LoginLog], and then keeps the new state. The caller holds the state lock and the outbox's report lock, so
// that no other writer takes a number.
type LoginStep struct {
	State  LoginStore
	Outbox LastReports
	Pub    Publisher
	Log    Reader
	// Clock times the step's bound: a full batch is followed by another only while the step is younger than
	// journalctlBound. It is time.Now outside tests, whose monotonic readings keep a wall clock that steps back from
	// stretching the step.
	Clock func() time.Time
}

// Run is 1 login step for host at now. A host with no state starts its cursor at the end of the log, so old history is
// not reported as new logins. It writes fewer than [spool.KeptReports] reports, since 1 more would have the outbox's
// prune remove one of this run's own before sync posts it.
func (s LoginStep) Run(ctx context.Context, host string, now time.Time) LoginRun {
	run, err := s.run(ctx, host, now)
	run.Err = err
	return run
}

func (s LoginStep) run(ctx context.Context, host string, now time.Time) (LoginRun, error) {
	var run LoginRun
	start := s.Clock()
	stored, had, err := s.State.LoginState(ctx)
	if err != nil {
		return run, fmt.Errorf("report: login state: %w", err)
	}
	run.Unshown = stored.Unshown
	kept, err := s.recovered(stored)
	if err != nil {
		return run, err
	}
	run.Seq = kept.Seq
	if !had || !s.Log.owns(kept.Cursor) {
		// A cursor of another source, or a state that is gone while the outbox holds any report, counts as 1 lost line.
		// It is counted before start keeps the state, so that a read which then fails leaves it for the next run.
		lost := had || kept.Seq > 0 || kept.ClaimSeq > 0 || s.appliedBefore()
		if lost {
			kept.Lost, kept.Unshown = kept.Lost+1, kept.Unshown+1
		}
		if kept, err = s.start(ctx, kept); err != nil {
			return run, err
		}
		stored, run.Unshown = kept, kept.Unshown
		// The loss is part of this run's batch, which a login report has to carry, so the step reads on from the end
		// that it took.
		if !lost {
			return run, nil
		}
	}
	ts, wrote := s.loginTS(now.Unix(), kept.LastTS), 0
	for {
		ls, err := s.Log.Read(ctx, kept.Cursor, now)
		if err != nil {
			return run, err
		}
		b, err := BuildLogins(host, kept, ls, ts)
		if err != nil {
			return run, err
		}
		if err := s.Pub.LoginLog(b); err != nil {
			return run, err
		}
		if b.Payload != nil {
			wrote++
		}
		if b.State != stored {
			if err := s.State.SetLoginState(ctx, b.State); err != nil {
				return run, err
			}
			stored = b.State
		}
		kept = b.State
		run.Seq, run.Unshown, run.Full, run.Last = kept.Seq, kept.Unshown, ls.full, ls.lastAt()
		if !ls.full || s.Clock().Sub(start) >= journalctlBound || wrote >= spool.KeptReports {
			run.Read, run.Proof = true, ls.proof
			return run, nil
		}
	}
}

// loginTS is the outbox's next ts ([spool.Spool.NextTS]), or 1 past last when that is later, so that a clock that went
// back never dates a report before the one that it names. A last more than the outbox's bound ahead of now is not
// followed ([spool.TSAfter]).
func (s LoginStep) loginTS(now int64, last uint64) uint64 {
	return uint64(max(s.Pub.Out.NextTS(now), spool.TSAfter(now, int64(last)), 0)) //nolint:gosec // G115: a report's ts is at most 2^53-1
}

// appliedBefore is whether the outbox holds an applied report, which shows that a login step ran before. A file that
// cannot be read counts as there, since a loss counted for nothing costs only a notice.
func (s LoginStep) appliedBefore() bool {
	_, err := s.Outbox.LastApplied()
	return !errors.Is(err, fs.ErrNotExist)
}

func (s LoginStep) start(ctx context.Context, st LoginState) (LoginState, error) {
	c, err := s.Log.Start(ctx)
	if err != nil {
		return st, err
	}
	st.Cursor = c
	return st, s.State.SetLoginState(ctx, st)
}

// Reported takes the losses that run's login notice showed out of the kept state, once the caller has made durable an
// applied report with that notice. The caller holds the state lock, so no step counts more in between.
func Reported(ctx context.Context, store LoginStore, run LoginRun) error {
	if run.Unshown == 0 {
		return nil
	}
	st, had, err := store.LoginState(ctx)
	if err != nil || !had {
		return err
	}
	st.Unshown -= min(st.Unshown, run.Unshown)
	return store.SetLoginState(ctx, st)
}

// recovered is st with the number and the ts of the newest login and claim reports in the outbox, where the outbox is
// ahead of st, as after a crash or a lost state file. Numbering from st alone would write a number again with other
// bytes.
func (s LoginStep) recovered(st LoginState) (LoginState, error) {
	seq, err := s.Outbox.LastSeq(spool.LoginsDir)
	if err != nil {
		return LoginState{}, fmt.Errorf("report: the last login report: %w", err)
	}
	if seq > st.Seq {
		sealed, err := s.Outbox.Report(spool.LoginsDir, seq)
		if err != nil {
			return LoginState{}, fmt.Errorf("report: the last login report: %w", err)
		}
		r, err := hostreport.DecodeLogins(sealed.Payload)
		if err != nil {
			return LoginState{}, fmt.Errorf("report: outbox/%s/%d.json: %w", spool.LoginsDir, seq, err)
		}
		st.Seq, st.LastTS = seq, r.TS
	}
	claimSeq, err := s.Outbox.LastSeq(spool.ClaimsDir)
	if err != nil {
		return LoginState{}, fmt.Errorf("report: the last claim report: %w", err)
	}
	st.ClaimSeq = max(st.ClaimSeq, claimSeq)
	return st, nil
}
