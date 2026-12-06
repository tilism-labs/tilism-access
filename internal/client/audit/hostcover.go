package audit

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// withholdAfter is how long past the first applied report that named a login report the device waits for it before it lists it
// as missing, and pendingLimit how long by its own clock, so that a coordinator that stops serving applied reports can't keep a
// report pending.
const (
	withholdAfter = keepAfter
	pendingLimit  = coveredWithin
)

type HostResult struct {
	Name    string
	Verdict Verdict
	// ClockAhead is a newest report that was past the device's clock by more than 10 minutes, so that nothing was taken from it.
	ClockAhead bool
	Pending    int
}

// coverage runs after the chain check and the issuance check, and returns the results of each host in the policy's order. A host
// with no verified key document is covered as the entry that the device kept for the host name stands, and is not covered when
// it kept none.
func (r *run) coverage(ctx context.Context, reads []hostRead) ([]HostResult, error) {
	results := make([]HostResult, 0, len(reads))
	for _, rd := range reads {
		i, err := r.entryFor(rd)
		if err != nil {
			return nil, err
		}
		if i < 0 {
			results = append(results, HostResult{Name: rd.name, Verdict: Verdict{Standing: NotCovered, Why: WhyNoReport}})
			continue
		}
		res, err := r.coverHost(ctx, &r.state.Hosts[i], rd)
		if err != nil {
			return nil, err
		}
		results = append(results, res)
	}
	r.state.trimListed(r.now)
	return results, nil
}

// entryFor is the index of the host entry that coverage walks for rd, or -1 for a host with no verified key document whose name
// has no kept entry. A kept entry is walked with no report so that a coordinator that withholds the host's key document can't keep
// a report pending for ever.
func (r *run) entryFor(rd hostRead) (int, error) {
	if rd.keyed {
		return r.state.enter(rd, r.now)
	}
	return slices.IndexFunc(r.state.Hosts, func(h Host) bool { return h.Name == rd.name }), nil
}

// HeldHostResults is the verdict of each host that the state holds an entry for, at the device's clock now in microseconds,
// in the order of the entries, shown when a run ended before its coverage. ClockAhead is false, because only a run that read
// a report knows that one was ahead.
func (s State) HeldHostResults(now uint64) []HostResult {
	out := make([]HostResult, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		if !slices.ContainsFunc(out, func(r HostResult) bool { return r.Name == h.Name }) {
			out = append(out, HostResult{Name: h.Name, Verdict: h.verdict(now), Pending: len(h.Pending)})
		}
	}
	return out
}

// coverHost does not cover a host that reused report numbers until a new entry starts, and reads its reports no further.
func (r *run) coverHost(ctx context.Context, h *Host, rd hostRead) (HostResult, error) {
	res := HostResult{Name: h.Name}
	if rd.applied != nil {
		t := h.take(*rd.applied, r.now)
		res.ClockAhead = t.ahead
		if err := r.listTaken(h.Name, t); err != nil {
			return HostResult{}, err
		}
	}
	if !h.ReusedNumbers {
		if err := r.coverReports(ctx, h, rd); err != nil {
			return HostResult{}, err
		}
	}
	res.Verdict, res.Pending = h.verdict(r.now), len(h.Pending)
	return res, nil
}

func (r *run) listTaken(host string, t taken) error {
	if t.reused {
		if err := r.state.Open.Add(host, KindReusedNumbers, Entry{At: t.reusedFrom}); err != nil {
			return err
		}
	}
	if t.periodAt != 0 {
		return r.state.Open.Add(host, KindNotCoveredPeriod, Entry{At: t.periodAt, To: t.periodTo})
	}
	return nil
}

// coverReports covers the host's reports. [hostreport.CountLogins] alone decides whether 2 reports share 1 `seq`.
func (r *run) coverReports(ctx context.Context, h *Host, rd hostRead) error {
	payloads := make([][]byte, len(rd.logins))
	for i, doc := range rd.logins {
		payloads[i] = doc.payload
	}
	if _, err := hostreport.CountLogins(h.Name, payloads); err != nil {
		if !errors.Is(err, hostreport.ErrSeqReused) {
			return err
		}
		h.ReusedNumbers, h.ReusedFrom = true, cmp.Or(h.heldTS(), r.now)
		return r.state.Open.Add(h.Name, KindReusedNumbers, Entry{At: h.ReusedFrom})
	}
	c, err := newCovering(h, rd.logins, r.now, r.state.Start)
	if err != nil {
		return err
	}
	p := c.plan()
	if err := r.listRuns(h, p); err != nil {
		return err
	}
	if err := r.judgeLogins(ctx, c, p); err != nil {
		return err
	}
	return c.finish(p)
}

func (r *run) listRuns(h *Host, p plan) error {
	for _, e := range p.runs {
		if err := r.state.Open.Add(h.Name, e.kind, e.entry); err != nil {
			return err
		}
	}
	return nil
}

// enter is the host entry of rd's name and report key, and its index. A new report key starts a new entry and turns the old entry's
// reports above its last judged seq into 1 not-covered entry, and the new entry keeps the drop mark, so that a row the device dropped
// while the old entry held it still reads as dropped.
func (s *State) enter(rd hostRead, now uint64) (int, error) {
	if i := slices.IndexFunc(s.Hosts, func(h Host) bool { return h.Name == rd.name && h.Key == rd.key.Key }); i >= 0 {
		return i, nil
	}
	fresh := Host{Name: rd.name, Key: rd.key.Key}
	i := slices.IndexFunc(s.Hosts, func(h Host) bool { return h.Name == rd.name })
	if i < 0 {
		s.Hosts = append(s.Hosts, fresh)
		return len(s.Hosts) - 1, nil
	}
	old := s.Hosts[i]
	fresh.DropMark = old.DropMark
	s.Hosts[i] = fresh
	to := now
	if rd.applied != nil {
		to = satMicros(rd.applied.TS)
	}
	return i, s.listReplaced(old, to)
}

func (s *State) listReplaced(old Host, to uint64) error {
	if old.ProofApplied == nil || old.ProofApplied.LoginSeq <= old.LastJudgedSeq {
		return nil
	}
	key, err := fingerprintOf(old.Key)
	if err != nil {
		return err
	}
	e := Entry{ReportKey: key, SeqFrom: old.LastJudgedSeq + 1, SeqTo: old.ProofApplied.LoginSeq, At: min(cmp.Or(old.LastJudgedTS, s.Start), to), To: to}
	return s.Open.Add(old.Name, KindNotCoveredRun, e)
}

func (s State) entryOf(name, key string) Host {
	if i := slices.IndexFunc(s.Hosts, func(h Host) bool { return h.Name == name && h.Key == key }); i >= 0 {
		return s.Hosts[i]
	}
	return Host{Name: name, Key: key}
}

// pruneHosts drops each host entry that the policy head no longer lists and that no kept row can still need, because every row's
// valid_before is judged through.
func (s *State) pruneHosts(listed []string) {
	var latest uint64
	for _, row := range s.Kept {
		latest = max(latest, row.ValidBefore)
	}
	needed := KeptRow{ValidBefore: latest}
	s.Hosts = slices.DeleteFunc(s.Hosts, func(h Host) bool {
		return !slices.Contains(listed, h.Name) && (len(s.Kept) == 0 || !h.holds(needed))
	})
}

// trimListed forgets each listed report whose `ts` is 30 days before the device's clock, and past [MaxListed] the ones with the
// oldest `ts`. A forgotten report's run stays open as withheld, so the cap costs only the late judging of that report.
func (s *State) trimListed(now uint64) {
	type ref struct{ host, at int }
	var live []ref
	for i := range s.Hosts {
		h := &s.Hosts[i]
		h.Listed = slices.DeleteFunc(h.Listed, func(l Listed) bool { return satAdd(l.TS, micros(retention)) <= now })
		for j := range h.Listed {
			live = append(live, ref{i, j})
		}
	}
	if len(live) <= MaxListed {
		return
	}
	slices.SortStableFunc(live, func(a, b ref) int {
		return cmp.Compare(s.Hosts[a.host].Listed[a.at].TS, s.Hosts[b.host].Listed[b.at].TS)
	})
	forget := make(map[ref]bool, len(live)-MaxListed)
	for _, x := range live[:len(live)-MaxListed] {
		forget[x] = true
	}
	for i := range s.Hosts {
		var kept []Listed
		for j, l := range s.Hosts[i].Listed {
			if !forget[ref{i, j}] {
				kept = append(kept, l)
			}
		}
		s.Hosts[i].Listed = kept
	}
}
