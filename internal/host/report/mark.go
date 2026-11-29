package report

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

type Mark struct {
	// Time is the time high-water mark, which [AdvanceMark] moves up and nothing moves down.
	Time uint64 `bundle:"time,omitempty"`
	// LastVerifiedSync is the ts of the latest sync proof that verified. It bounds how far the mark may rise.
	LastVerifiedSync uint64 `bundle:"last_verified_sync,omitempty"`
	// FirstSyncApply is the host's clock when it first applied a grants document that sets routine_sync_hours. Nothing
	// moves it once it is set.
	FirstSyncApply uint64 `bundle:"first_sync_apply,omitempty"`
	// RejectedHash and RejectedVersion name the newest grants document that the host reverted or refused, which every
	// applied report names while the host is rolled back. They are both set or both empty, and the version is of at least
	// 1.
	RejectedHash    string `bundle:"rejected_hash,omitempty"`
	RejectedVersion uint64 `bundle:"rejected_version,omitempty"`
}

var markLimits = canon.Limits{MaxBytes: 512, MaxDepth: 1, MaxKey: 24, MaxString: 80, MaxEntries: 5, MaxValues: 6, MaxHeld: 1 << 10}

func (m Mark) validate() error {
	if (m.RejectedHash == "") != (m.RejectedVersion == 0) {
		return errors.New("rejected_hash and rejected_version are not both set or both empty")
	}
	if m.RejectedHash != "" && !names.ValidPreviousHash(m.RejectedHash) {
		return errors.New("rejected_hash is not a document hash")
	}
	return nil
}

// EncodeMark is m as the bytes of state/mark.json. It refuses a mark that [DecodeMark] would refuse, so that the host
// never writes a file it cannot read.
func EncodeMark(m Mark) ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("report: mark: %w", err)
	}
	return canon.Encode(&m)
}

func DecodeMark(b []byte) (Mark, error) {
	return canon.DecodeChecked(b, markLimits, Mark.validate)
}

type MarkState interface {
	TimeMark(ctx context.Context) (uint64, error)
	// SetTimeMark stores mark durably before it returns, and it is called only with a mark above the stored one.
	SetTimeMark(ctx context.Context, mark uint64) error
	// LastVerifiedSync is the ts of the latest sync proof that verified, and false for a host that has verified none.
	LastVerifiedSync(ctx context.Context) (ts uint64, ok bool, err error)
}

// AdvanceMark raises the host's time high-water mark toward now, and the mark never decreases, so a clock turned back
// revives nothing. A host with sync keys never raises it past the ts of its latest verified sync proof plus
// [hostreport.ClockWindow], so a clock that ran fast once cannot spend every record.
func AdvanceMark(ctx context.Context, st MarkState, now time.Time, g bundle.Grants) (uint64, error) {
	mark, err := st.TimeMark(ctx)
	if err != nil {
		return 0, fmt.Errorf("report: time mark: %w", err)
	}
	want := uint64(max(now.Unix(), 0))
	if g.SyncKeys.Len() > 0 {
		ts, ok, err := st.LastVerifiedSync(ctx)
		if err != nil {
			return 0, fmt.Errorf("report: last verified sync: %w", err)
		}
		if !ok {
			return mark, nil
		}
		want = min(want, ts+uint64(hostreport.ClockWindow/time.Second))
	}
	if want <= mark {
		return mark, nil
	}
	if err := st.SetTimeMark(ctx, want); err != nil {
		return 0, fmt.Errorf("report: store time mark: %w", err)
	}
	return want, nil
}
