package bundle

import (
	"iter"
	"time"
)

// roleStateBudget is the most that a [Readmitter] keeps of its counts of the capped roles. With apply's worst case beside it,
// the walk's slots, the largest grants document and the 1 role that passes the budget, it leaves 2.5 MiB of the 48 MiB
// GOMEMLIMIT.
const roleStateBudget = 1 << 20

// Readmitter judges the batches of 1 readmission, giving each the verdicts of [ReadmitStored] over the store as it stands
// then. The caller writes each verdict before it judges the next batch, so the store a batch is judged over is the one that
// the Readmitter counted. A Readmitter belongs to 1 grants document, 1 instant and 1 goroutine.
type Readmitter struct {
	s      scope
	held   iter.Seq2[Stored, error]
	record func(id string) (Stored, error)
	now    time.Time
	reader *storedSource
	cs     *capState
	loaded map[string]bool
	budget int
	spent  bool
	batch  map[string]*Record
}

// NewReadmitter returns a Readmitter for the grants document g that judges as of now. held is read up to 7 times for the
// first role that a batch needs and 2 times more for each role after it, and must give the same records each time. record
// gives the stored record with an ID, and a [Stored] whose Load fails for one the store does not hold.
func NewReadmitter(g Grants, held iter.Seq2[Stored, error], record func(id string) (Stored, error), now time.Time) *Readmitter {
	s := newScope(g)
	return &Readmitter{s: s, held: held, record: record, now: now, reader: newAdmitSource(s, nil), loaded: map[string]bool{}, budget: roleStateBudget, batch: map[string]*Record{}}
}

// Readmit is [ReadmitStored] for the next batch, over the store as the verdicts of the batches before left it, with an
// [Admission] for each of sts in order. The error is for a store that cannot be read or for an owner record, which a
// readmission never judges. After an error the Readmitter reads the store again for its next batch.
func (r *Readmitter) Readmit(sts []Stored) ([]Admission, error) {
	out, err := judgeInputs(len(sts), func(i int) (cand, error) { return storedCandidate(sts[i]) }, r.judge)
	clear(r.batch)
	if err != nil {
		r.drop()
	}
	return out, err
}

func (r *Readmitter) judge(cands []cand) ([]Admission, error) {
	for _, c := range cands {
		if c.rev.Role == "owner" {
			return nil, refuse(ErrInvalid, "%s is an owner record, and a readmission judges none", quote([]byte(c.id)))
		}
	}
	out, best, queue := prepareBatch(r.s, nil, cands)
	if len(queue) > 0 {
		run := make([]Record, len(queue))
		for k := range queue {
			run[k] = queue[k].rec
		}
		verdicts, err := r.verdicts(run)
		if err != nil {
			return nil, err
		}
		keep(out, queue, run, verdicts)
	}
	shareCopies(out, cands, best)
	return out, nil
}

func (r *Readmitter) verdicts(run []Record) ([]error, error) {
	if !r.spent {
		if err := r.count(run); err != nil {
			return nil, err
		}
	}
	if r.spent {
		return r.walked(run)
	}
	// A record that both a clear and a retire of 1 owner record name is held for the walk of the batch, since the retire
	// can end the clears and bring back the entries that they ended. The counts cannot say that, so the batch is judged by
	// a walk.
	for _, rec := range run {
		if r.cs.w.strays.watches(idKey(rec.id)) {
			return r.walked(run)
		}
	}
	verdicts := make([]error, len(run))
	for k := range run {
		rec := &run[k]
		r.batch[rec.id] = rec
		v, err := r.cs.try(rec)
		if err != nil {
			return nil, err
		}
		if v != nil {
			delete(r.batch, rec.id)
		}
		verdicts[k] = v
	}
	// The admissions of 1 batch can make copies of originals that the store holds, up to the caps, so the counts are measured
	// again after each batch, and the next one is judged by a walk when they have passed the budget.
	if r.cs.bytes() > r.budget {
		r.spend()
	}
	return verdicts, nil
}

func (r *Readmitter) walked(run []Record) ([]error, error) {
	r.drop()
	return capRun(r.s, newAdmitSource(r.s, r.held), nil, nil, run, r.now)
}

func (r *Readmitter) drop() {
	r.cs = nil
	clear(r.loaded)
}

func (r *Readmitter) spend() {
	r.drop()
	r.spent = true
}

// count has the counts hold each role of run, 1 role at a time so that the budget is measured before the next role is
// counted, and spends the Readmitter when the counts pass it. A role is counted when a candidate of it first comes, so
// that no record of it was admitted before.
func (r *Readmitter) count(run []Record) error {
	for _, rec := range run {
		role := rec.rev.Role
		if r.loaded[role] {
			continue
		}
		if r.cs == nil {
			cs, err := newCapState(r.s, newAdmitSource(r.s, r.held), r.now, &strays{})
			if err != nil {
				return err
			}
			r.cs = cs
		}
		if err := r.cs.load(r.cs.w.src, &wasOrigins{cur: -1}, func(name string) bool { return name == role }, nil, nil); err != nil {
			return err
		}
		r.cs.origin = lookedUp{r}
		r.loaded[role] = true
		if r.cs.bytes() > r.budget {
			r.spend()
			return nil
		}
	}
	return nil
}

type lookedUp struct{ r *Readmitter }

func (h lookedUp) entry(k entryKey) (entryInfo, bool, error) {
	id := idString(k.rec)
	rec, ok := h.r.batch[id]
	if !ok {
		st, err := h.r.record(id)
		if err != nil {
			return entryInfo{}, false, err
		}
		if rec, err = h.r.reader.read(st); err != nil {
			return entryInfo{}, false, err
		}
	}
	if rec == nil || int(k.index) >= len(rec.items) {
		return entryInfo{}, false, nil
	}
	return h.r.cs.infoOf(rec, int(k.index)), true, nil
}
