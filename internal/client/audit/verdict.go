package audit

import (
	"cmp"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const coveredWithin = 24 * time.Hour

type Standing int

const (
	// Covered is a host whose newest report is under 24 hours old and has `login-proof`.
	Covered Standing = iota + 1
	// NotCheckable is a host whose newest report is under 24 hours old and lacks `login-proof`, when no earlier report had it. It
	// is no alarm.
	NotCheckable
	NotCovered
)

type Why string

const (
	WhyStale Why = "stale"
	// WhyLostProof is a newest report that lacks `login-proof` after an earlier one had it.
	WhyLostProof Why = "lost-proof"
	// WhyNoReport is a host that has not reported, which is `not_found` from `GetHostReport`.
	WhyNoReport      Why = "no-report"
	WhyReusedNumbers Why = "reused-numbers"
)

// Verdict is the host's standing from the newest verified applied report that the device holds, at the device's clock. It is
// the 1 owner of that rule: the drop of a row by count and the end of a not-covered period both read it.
type Verdict struct {
	Standing Standing
	Why      Why
	// Since is where the not-covered period runs from, in microseconds, and 0 for a host that has none, such as one that has not
	// reported.
	Since uint64
}

// verdict is the host's verdict at the device's clock now, in microseconds. A host that reused report numbers is not covered
// whatever its reports say, and so is one with no applied report.
func (h Host) verdict(now uint64) Verdict {
	switch a := h.Applied; {
	case h.ReusedNumbers:
		return Verdict{Standing: NotCovered, Why: WhyReusedNumbers, Since: h.ReusedFrom}
	case a == nil:
		return Verdict{Standing: NotCovered, Why: WhyNoReport}
	case a.TS <= now && now-a.TS >= micros(coveredWithin):
		return Verdict{Standing: NotCovered, Why: WhyStale, Since: h.periodStart()}
	case !a.Proof && h.ProofSeen:
		return Verdict{Standing: NotCovered, Why: WhyLostProof, Since: h.periodStart()}
	case !a.Proof:
		return Verdict{Standing: NotCheckable}
	}
	return Verdict{Standing: Covered}
}

// periodStart is 1 hour before the `ts` of the host's last report with the cap, because the cap vouches only for lines that the
// log held 1 hour before its `ts`, or the `ts` of its newest report when none had it.
func (h Host) periodStart() uint64 {
	if h.ProofApplied == nil {
		return h.Applied.TS
	}
	return satSub(h.ProofApplied.TS, micros(keepAfter))
}

func satSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

type taken struct {
	// ahead is a report past the device's clock by more than 10 minutes: nothing was taken from it.
	ahead              bool
	reused             bool
	reusedFrom         uint64
	periodAt, periodTo uint64
}

// take counts the applied report a only when its `ts` is above that of the newest applied report that h holds and at most 10
// minutes past now: a report from the future is [taken.ahead], and an older one changes nothing. A counted report whose
// login_seq is below that of the newest report with the cap, or below the last judged seq, is a snapshot restore and sets
// [Host.ReusedNumbers].
func (h *Host) take(a hostreport.AppliedReport, now uint64) taken {
	ts := satMicros(a.TS)
	switch {
	case ts > satAdd(now, micros(clockSkew)):
		return taken{ahead: true}
	case h.Applied != nil && ts <= h.Applied.TS:
		return taken{}
	}
	var out taken
	was := h.verdict(now)
	if a.LoginSeq != 0 && a.LoginSeq < h.newestLoginSeq() && !h.ReusedNumbers {
		out.reused, out.reusedFrom = true, cmp.Or(h.heldTS(), ts)
		h.ReusedNumbers, h.ReusedFrom = true, out.reusedFrom
	}
	h.Applied = &Applied{LoginSeq: a.LoginSeq, Proof: canon.ListHas(a.Caps, hostreport.CapLoginProof), TS: ts}
	if h.Applied.Proof {
		h.ProofSeen, h.ProofApplied = true, h.Applied
	}
	if was.Standing == NotCovered && was.Since != 0 && h.verdict(now).Standing != NotCovered {
		out.periodAt, out.periodTo = was.Since, ts
	}
	return out
}

func (h Host) newestLoginSeq() uint64 {
	if h.ProofApplied == nil {
		return h.LastJudgedSeq
	}
	return max(h.LastJudgedSeq, h.ProofApplied.LoginSeq)
}

func (h Host) heldTS() uint64 {
	if h.Applied == nil {
		return 0
	}
	return h.Applied.TS
}
