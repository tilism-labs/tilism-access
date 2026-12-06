package audit

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

type needKind int

const (
	needHeld needKind = iota + 1
	needJudged
	needListed
	needMissing
)

type need struct {
	kind needKind
	seq  uint64
	ts   uint64
	upTo uint64
	doc  *loginDoc
}

type known struct {
	ts, prev, prevTS uint64
	doc              *loginDoc
}

type cursor struct{ seq, ts, above uint64 }

type runEntry struct {
	seq   uint64
	kind  Kind
	entry Entry
}

type judgeItem struct {
	doc  *loginDoc
	late bool
}

type plan struct {
	needs   []need
	judge   []judgeItem
	pending []Pending
	listed  []Listed
	runs    []runEntry
}

type covering struct {
	h      *Host
	key    string
	now    uint64
	start  uint64
	known  map[uint64]known
	seqs   []uint64
	listed map[uint64]uint64
	held   map[uint64]*loginDoc
}

// newCovering collects what the walk follows. A report that was judged is followed by its kept links and is not judged again, even
// when the service serves it.
func newCovering(h *Host, docs []loginDoc, now, start uint64) (*covering, error) {
	key, err := fingerprintOf(h.Key)
	if err != nil {
		return nil, err
	}
	c := &covering{h: h, key: key, now: now, start: start, known: make(map[uint64]known), listed: make(map[uint64]uint64, len(h.Listed)), held: make(map[uint64]*loginDoc)}
	for _, l := range h.Listed {
		c.listed[l.Seq] = l.TS
	}
	for i := range docs {
		c.held[docs[i].report.Seq] = &docs[i]
	}
	for seq, doc := range c.held {
		if seq > h.LastJudgedSeq {
			r := doc.report
			c.known[seq] = known{ts: satMicros(r.TS), prev: r.PrevNonEmpty, prevTS: satMicros(r.PrevNonEmptyTS), doc: doc}
		}
	}
	for _, j := range h.Judged {
		c.known[j.Seq] = known{ts: j.TS, prev: j.PrevNonempty, prevTS: j.PrevNonemptyTS}
	}
	c.seqs = make([]uint64, 0, len(c.known))
	for seq := range c.known {
		c.seqs = append(c.seqs, seq)
	}
	slices.Sort(c.seqs)
	return c, nil
}

func (c *covering) loginSeq() uint64 {
	if c.h.ProofApplied == nil {
		return 0
	}
	return c.h.ProofApplied.LoginSeq
}

func (c *covering) named(seq uint64) uint64 {
	if i := slices.IndexFunc(c.h.Pending, func(p Pending) bool { return p.Seq == seq }); i >= 0 {
		return c.h.Pending[i].NamedTS
	}
	return c.h.ProofApplied.TS
}

func (c *covering) below(seq uint64) cursor {
	i, _ := slices.BinarySearch(c.seqs, seq)
	if i == 0 || c.seqs[i-1] <= c.h.LastJudgedSeq {
		return cursor{}
	}
	s := c.seqs[i-1]
	return cursor{seq: s, ts: c.known[s].ts}
}

// walk follows `prev_nonempty` down from the report at the `login_seq` to the last judged seq, the host's first report, or the
// first report whose `ts` is before the device's start, and returns the reports in ascending `seq`. Past a report that the
// device lacks, it goes on from the highest report that it holds below it.
func (c *covering) walk() []need {
	top := c.loginSeq()
	if top <= c.h.LastJudgedSeq {
		return nil
	}
	var out []need
	cur := cursor{seq: top, ts: c.named(top), above: c.named(top)}
	for cur.seq > c.h.LastJudgedSeq {
		n, next := c.look(cur)
		out = append(out, n)
		if c.h.LastJudgedSeq == 0 && n.ts < c.start || next.seq >= cur.seq {
			break
		}
		cur = next
	}
	slices.Reverse(out)
	return out
}

func (c *covering) look(cur cursor) (need, cursor) {
	if k, ok := c.known[cur.seq]; ok {
		kind := needJudged
		if k.doc != nil {
			kind = needHeld
		}
		return need{kind: kind, seq: cur.seq, ts: k.ts, doc: k.doc}, cursor{seq: k.prev, ts: k.prevTS, above: k.ts}
	}
	if ts, ok := c.listed[cur.seq]; ok {
		return need{kind: needListed, seq: cur.seq, ts: ts}, c.below(cur.seq)
	}
	return need{kind: needMissing, seq: cur.seq, ts: cur.ts, upTo: cur.above}, c.below(cur.seq)
}

func (c *covering) plan() plan {
	p := plan{needs: c.walk()}
	for i := range p.needs {
		n := &p.needs[i]
		switch n.kind {
		case needHeld:
			_, late := c.listed[n.seq]
			p.judge = append(p.judge, judgeItem{doc: n.doc, late: late})
			if r := n.doc.report; r.Lost != 0 && !late {
				p.runs = append(p.runs, c.lossy(r))
			}
		case needMissing:
			c.settle(&p, n)
		case needJudged, needListed:
		}
	}
	for seq, doc := range c.held {
		if _, listed := c.listed[seq]; listed && !slices.ContainsFunc(p.needs, func(n need) bool { return n.seq == seq && n.kind == needHeld }) {
			p.judge = append(p.judge, judgeItem{doc: doc, late: true})
		}
	}
	slices.SortFunc(p.judge, func(a, b judgeItem) int { return cmp.Compare(a.doc.report.Seq, b.doc.report.Seq) })
	return p
}

func (c *covering) pendingOf(seq uint64) Pending {
	if i := slices.IndexFunc(c.h.Pending, func(p Pending) bool { return p.Seq == seq }); i >= 0 {
		return c.h.Pending[i]
	}
	return Pending{Seq: seq, NamedTS: c.h.ProofApplied.TS, VerifiedAt: c.now}
}

// settle keeps the missing report n pending until a verified applied report is at least 1 hour after the first that named it, or 24
// hours of the device's clock have passed since, and then lists it. It is withheld while its `ts` is under 30 days before the
// device's clock and not covered after that. It keeps that tier and is never listed again.
func (c *covering) settle(p *plan, n *need) {
	pend := c.pendingOf(n.seq)
	waited := c.h.Applied != nil && c.h.Applied.TS >= satAdd(pend.NamedTS, micros(withholdAfter)) || c.now >= satAdd(pend.VerifiedAt, micros(pendingLimit))
	if !waited {
		p.pending = append(p.pending, pend)
		return
	}
	kind := KindNotCoveredRun
	if satAdd(n.ts, micros(retention)) > c.now {
		kind = KindWithheld
	}
	n.kind = needListed
	p.listed = append(p.listed, Listed{Seq: n.seq, TS: n.ts})
	p.runs = append(p.runs, c.run(kind, n.seq, n.seq, c.runStart(n.seq), n.upTo))
}

func (c *covering) runStart(seq uint64) uint64 {
	if b := c.below(seq); b.seq != 0 {
		return b.ts
	}
	if c.h.LastJudgedSeq != 0 {
		return c.h.LastJudgedTS
	}
	return c.start
}

// lossy makes a covered report with `lost` a run of login reports from 1 hour before the host's judged-through `ts` to the report's
// own `ts`. It is not covered when no certificate login was lost, and a lost-login alarm otherwise.
func (c *covering) lossy(r hostreport.LoginReport) runEntry {
	ts := satMicros(r.TS)
	from := satSub(c.h.JudgedThrough, micros(keepAfter))
	if c.h.JudgedThrough == 0 {
		from = c.start
	}
	kind := KindNotCoveredRun
	if r.LostCert != 0 {
		kind = KindLostLogin
	}
	return c.run(kind, r.Seq, r.Seq, from, ts)
}

// run's span never ends before it starts.
func (c *covering) run(kind Kind, seqFrom, seqTo, from, to uint64) runEntry {
	return runEntry{seq: seqFrom, kind: kind, entry: Entry{ReportKey: c.key, SeqFrom: seqFrom, SeqTo: seqTo, At: min(from, to), To: to}}
}

// finish sets the last judged seq to the highest needed report with every needed report below it judged or listed, so that no
// report below a pending one is skipped. The judged-through `ts` moves only here, so that an applied report of this run can't move
// the start of a lossy report's span past its loss.
func (c *covering) finish(p plan) error {
	h := c.h
	before := h.LastJudgedSeq
	if seq, ts := c.judgedTo(p); seq > h.LastJudgedSeq {
		h.LastJudgedSeq, h.LastJudgedTS = seq, ts
	}
	h.Judged = c.keptJudged(p)
	h.Pending = p.pending
	h.Listed = c.keptListed(p)
	counts, err := c.keptCounts(h.LastJudgedSeq > before)
	if err != nil {
		return err
	}
	h.Counts = counts
	if h.ProofApplied != nil && h.LastJudgedSeq >= h.ProofApplied.LoginSeq {
		h.JudgedThrough = max(h.JudgedThrough, h.ProofApplied.TS)
	}
	return nil
}

// keptCounts is the most times that each LoginID appears in any 1 of the reports that the device keeps counts of. A kept report
// that this run lacks counts for nothing, so a login that it held is judged again if a later report repeats it, which
// over-reports and never hides.
func (c *covering) keptCounts(moved bool) ([]LoginCount, error) {
	h := c.h
	var payloads [][]byte
	for seq, doc := range c.held {
		if seq == h.LastJudgedSeq || slices.ContainsFunc(h.Judged, func(j Judged) bool { return j.Seq == seq }) {
			payloads = append(payloads, doc.payload)
		}
	}
	counts, err := hostreport.CountLogins(h.Name, payloads)
	if err != nil {
		return nil, fmt.Errorf("audit: the login counts of %s: %w", h.Name, err)
	}
	if !moved {
		for id, n := range countsOf(h.Counts) {
			counts[id] = max(counts[id], n)
		}
	}
	return listOf(counts, maxList), nil
}

func (c *covering) judgedTo(p plan) (seq, ts uint64) {
	seq, ts = c.h.LastJudgedSeq, c.h.LastJudgedTS
	for _, n := range p.needs {
		if n.kind == needMissing {
			return seq, ts
		}
		seq, ts = n.seq, n.ts
	}
	return seq, ts
}

func (c *covering) keptJudged(p plan) []Judged {
	seq, _ := c.judgedTo(p)
	out := slices.DeleteFunc(slices.Clone(c.h.Judged), func(j Judged) bool { return j.Seq <= seq })
	for _, item := range p.judge {
		if r := item.doc.report; r.Seq > seq && !slices.ContainsFunc(out, func(j Judged) bool { return j.Seq == r.Seq }) {
			out = append(out, Judged{Seq: r.Seq, TS: satMicros(r.TS), PrevNonempty: r.PrevNonEmpty, PrevNonemptyTS: satMicros(r.PrevNonEmptyTS)})
		}
	}
	slices.SortFunc(out, func(a, b Judged) int { return cmp.Compare(a.Seq, b.Seq) })
	return out
}

func (c *covering) keptListed(p plan) []Listed {
	out := slices.DeleteFunc(slices.Clone(c.h.Listed), func(l Listed) bool { return c.held[l.Seq] != nil })
	out = append(out, p.listed...)
	slices.SortFunc(out, func(a, b Listed) int { return cmp.Compare(a.Seq, b.Seq) })
	return out
}
