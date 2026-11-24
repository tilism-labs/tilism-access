package bundle

import (
	"iter"
	"time"
)

// Readmitter judges the batches of 1 readmission, giving each the verdicts of [ReadmitStored] over the store as it stands
// then. The caller writes each verdict before it judges the next batch, so the store a batch is judged over is the one that
// the Readmitter counted. A Readmitter belongs to 1 grants document, 1 instant and 1 goroutine.
type Readmitter struct {
	s      scope
	held   iter.Seq2[Stored, error]
	now    time.Time
	cs     *capState
	loaded map[string]bool
}

// NewReadmitter returns a Readmitter for the grants document g that judges as of now. held is read up to 4 times for the
// first role that a batch needs and once more for each role after it, and must give the same records each time.
func NewReadmitter(g Grants, held iter.Seq2[Stored, error], now time.Time) *Readmitter {
	return &Readmitter{s: newScope(g), held: held, now: now, loaded: map[string]bool{}}
}

// Readmit is [ReadmitStored] for the next batch, over the store as the verdicts of the batches before left it, with an
// [Admission] for each of sts in order. The error is for a store that cannot be read or for an owner record, which a
// readmission never judges. After an error the Readmitter reads the store again for its next batch.
func (r *Readmitter) Readmit(sts []Stored) ([]Admission, error) {
	out, err := judgeInputs(len(sts), func(i int) (cand, error) { return storedCandidate(sts[i]) }, r.judge)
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
	if err := r.count(run); err != nil {
		return nil, err
	}
	verdicts := make([]error, len(run))
	for k := range run {
		verdicts[k] = r.cs.try(&run[k])
	}
	return verdicts, nil
}

func (r *Readmitter) drop() {
	r.cs = nil
	clear(r.loaded)
}

// count has the counts hold each role of run, from the records that are held now. A role is counted when a candidate of it
// first comes, so that no record of it was admitted before.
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
		if err := r.cs.load(func(name string) bool { return name == role }, nil, nil); err != nil {
			return err
		}
		r.loaded[role] = true
	}
	return nil
}
